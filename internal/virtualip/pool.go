// Package virtualip leases virtual IPv4 destinations to names sharing a public IP.
// The engine serializes all access. A lease is durable before it can reach DNS.
package virtualip

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/ufna/keenetic-trassa/internal/rules"
)

var Prefix = netip.MustParsePrefix("198.18.0.0/15")

const (
	Limit        = 1024
	addressCount = 512 * 254
	minLifetime  = 15 * time.Minute
	maxLifetime  = 24 * time.Hour
	compactAfter = 4 << 20
)

type Lease struct {
	ID    uint64     `json:"id"`
	Real  netip.Addr `json:"real"`
	Names []string   `json:"names"`
	Until int64      `json:"until"`
}

// Scatter consecutive IDs over 32 /20 chains. With 1024 active leases held for
// at least 15 minutes each, a complete pass takes over 31 hours. The cursor
// survives restarts and compaction, even if all the leases have expired.
func (l Lease) Addr() netip.Addr {
	// Leave .0 and .255 unused even on clients assuming a /24.
	n := l.ID % addressCount
	group, host := n%32, n/32
	return netip.AddrFrom4([4]byte{198, 18 + byte(group/16), byte(group%16*16 + host/254), byte(host%254) + 1})
}

func Public(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && a.As4()[0] != 0 && a.As4()[0] < 224 && !Prefix.Contains(a) && !carrier.Contains(a)
}

var carrier = netip.MustParsePrefix("100.64.0.0/10")

type key struct {
	real netip.Addr
	name string
}

type Pool struct {
	path   string
	next   uint64
	leases map[netip.Addr]Lease
	keys   map[key]netip.Addr
	size   int64
}

func (p *Pool) Len() int { return len(p.leases) }

func (p *Pool) Translations() map[netip.Addr]netip.Addr {
	m := make(map[netip.Addr]netip.Addr, p.Len())
	for a, l := range p.leases {
		m[a] = l.Real
	}
	return m
}

func (p *Pool) Each(fn func(netip.Addr, Lease)) {
	for a, l := range p.leases {
		fn(a, l)
	}
}

func (p *Pool) Lookup(a netip.Addr) (Lease, bool) { l, ok := p.leases[a]; return l, ok }

func (p *Pool) Find(real netip.Addr, name string) (Lease, bool) {
	return p.Lookup(p.keys[key{real, name}])
}

func (p *Pool) Expire(now time.Time) []netip.Addr {
	var gone []netip.Addr
	for a, l := range p.leases {
		if now.Unix() >= l.Until {
			delete(p.keys, key{l.Real, l.Names[0]})
			delete(p.leases, a)
			gone = append(gone, a)
		}
	}
	return gone
}

// Plan is speculative until Commit. Each DNS packet is one batch.
type Plan struct {
	Replacements map[netip.Addr]netip.Addr
	Updates      []Lease
	next         uint64
}

func (p *Pool) Plan(now time.Time, names []string, addrs []netip.Addr, ttl time.Duration, conflict func(netip.Addr) bool) (Plan, error) {
	plan := Plan{next: p.next}
	if len(names) == 0 || len(names) > 8 {
		return plan, errors.New("invalid VirtualIp name chain")
	}
	if ttl > maxLifetime {
		return plan, errors.New("DNS TTL above one day")
	}
	// Leave headroom for another DNS response with a long TTL. Repeated
	// requests should not force a flash sync each time.
	until := now.Add(min(maxLifetime, max(ttl+2*time.Minute, minLifetime))).Unix() + 1
	for _, real := range addrs {
		if !Public(real) || plan.Replacements[real].IsValid() {
			continue
		}
		l, ok := p.Find(real, names[0])
		if !ok {
			if !conflict(real) {
				continue
			}
			if len(p.leases)+int(plan.next-p.next) >= Limit {
				return Plan{}, errors.New("virtual address limit reached")
			}
			l = Lease{ID: plan.next, Real: real}
			plan.next++
			if _, busy := p.Lookup(l.Addr()); busy {
				return Plan{}, errors.New("virtual address still live")
			}
		}
		if plan.Replacements == nil {
			plan.Replacements = make(map[netip.Addr]netip.Addr)
		}
		plan.Replacements[real] = l.Addr()
		// Keep the advertised TTL covered while avoiding flash writes for each hit.
		if !ok || !slices.Equal(names, l.Names) || l.Until < now.Add(ttl).Unix()+1 || l.Until < now.Add(minLifetime/2).Unix() {
			l.Names = slices.Clone(names)
			l.Until = max(l.Until, until)
			plan.Updates = append(plan.Updates, l)
		}
	}
	return plan, nil
}

type batch struct {
	Next   uint64  `json:"next"`
	Leases []Lease `json:"leases"`
}

func (p *Pool) put(l Lease) {
	p.leases[l.Addr()] = l
	p.keys[key{l.Real, l.Names[0]}] = l.Addr()
}

// Open reads only complete batches. A malformed journal must never silently
// reset the allocator and reuse an address still cached by a client.
func Open(path string, now time.Time) (*Pool, error) {
	p := &Pool{path: path, leases: map[netip.Addr]Lease{}, keys: map[key]netip.Addr{}}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return nil, errors.New("invalid VirtualIp journal")
	}
	p.size = st.Size()
	if st.ModTime().After(now) {
		now = st.ModTime()
	}
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("incomplete VirtualIp journal: %w", err)
		}
		var b batch
		if json.Unmarshal(line, &b) != nil || b.Next < p.next || b.Next > 1<<62 || len(b.Leases) > Limit {
			return nil, errors.New("invalid VirtualIp batch")
		}
		p.next = b.Next
		for _, l := range b.Leases {
			if l.Until <= now.Unix() {
				continue
			}
			if l.ID >= b.Next || !Public(l.Real) || len(l.Names) == 0 || len(l.Names) > 8 || l.Until > now.Add(maxLifetime+time.Minute).Unix() {
				return nil, errors.New("invalid VirtualIp lease")
			}
			for _, n := range l.Names {
				if normalized, err := rules.NormalizeName(n); err != nil || normalized != n {
					return nil, errors.New("invalid name in VirtualIp journal")
				}
			}
			if old, ok := p.Lookup(l.Addr()); ok && (old.Real != l.Real || old.Names[0] != l.Names[0] || old.ID != l.ID) {
				return nil, errors.New("conflicting VirtualIp address")
			}
			if old, ok := p.Find(l.Real, l.Names[0]); ok && old.ID != l.ID {
				return nil, errors.New("duplicate VirtualIp name")
			}
			p.put(l)
			if p.Len() > Limit {
				return nil, errors.New("too many VirtualIp leases")
			}
		}
	}
	return p, nil
}

func (p *Pool) Commit(plan Plan) error {
	if len(plan.Updates) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0700); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if p.size >= compactAfter {
		// Write a new complete journal before replacing the old one.
		snapshot := batch{Next: p.next}
		p.Each(func(_ netip.Addr, l Lease) { snapshot.Leases = append(snapshot.Leases, l) })
		if err := enc.Encode(snapshot); err != nil {
			return err
		}
	}
	if err := enc.Encode(batch{Next: plan.next, Leases: plan.Updates}); err != nil {
		return err
	}
	if err := p.write(buf.Bytes()); err != nil {
		return err
	}
	for _, l := range plan.Updates {
		p.put(l)
	}
	p.next = plan.next
	return nil
}

func (p *Pool) write(data []byte) error {
	compact := p.size >= compactAfter
	var f *os.File
	var err error
	if compact {
		f, err = os.CreateTemp(filepath.Dir(p.path), ".virtualip-*")
	} else {
		flags := os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW
		if p.size == 0 {
			flags |= os.O_CREATE
		}
		f, err = os.OpenFile(p.path, flags, 0600)
	}
	if err != nil {
		return err
	}
	if compact {
		defer os.Remove(f.Name())
	} else if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() || info.Size() != p.size {
		f.Close()
		return errors.New("VirtualIp journal changed on disk")
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err != nil && !compact {
		f.Truncate(p.size)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if compact {
		if err := os.Rename(f.Name(), p.path); err != nil {
			return err
		}
		p.size = 0
	}
	if p.size == 0 {
		// A new name (also after compaction) needs the directory synced.
		dir, err := os.Open(filepath.Dir(p.path))
		if err != nil {
			return err
		}
		if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
			return err
		}
	}
	p.size += int64(len(data))
	return nil
}
