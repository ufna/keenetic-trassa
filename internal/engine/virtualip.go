package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ufna/keenetic-trassa/internal/claims"
	"github.com/ufna/keenetic-trassa/internal/dnsmsg"
	"github.com/ufna/keenetic-trassa/internal/ippkt"
	"github.com/ufna/keenetic-trassa/internal/rules"
	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

type aliasSink interface {
	ConfigureAliases(map[netip.Addr]netip.Addr)
	SetAliases(map[netip.Addr]netip.Addr) error
}

type aliases struct {
	pool                       *virtualip.Pool
	sink                       aliasSink
	source                     netip.Addr
	local                      []netip.Prefix
	byReal                     map[netip.Addr][]netip.Addr
	routes                     map[netip.Addr]map[rules.View]rules.Action
	rewritten, skipped, failed int
}

func checkVirtualIP(pool *virtualip.Pool, local []netip.Prefix) error {
	for _, p := range local {
		if p.Overlaps(virtualip.Prefix) {
			return fmt.Errorf("VirtualIp range overlaps interface %s", p)
		}
	}
	var overlap netip.Addr
	pool.Each(func(_ netip.Addr, l virtualip.Lease) {
		for _, p := range local {
			if p.Contains(l.Real) {
				overlap = l.Real
			}
		}
	})
	if overlap.IsValid() {
		return fmt.Errorf("saved VirtualIp destination %s is now local", overlap)
	}
	return nil
}

// SetVirtualIP installs the selected mode and restores the previous layout
// if the kernel rejects the change. A nil pool turns VirtualIp off.
func (e *Engine) SetVirtualIP(pool *virtualip.Pool, source netip.Addr, local []netip.Prefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	sink, ok := e.sink.(aliasSink)
	if !ok {
		return fmt.Errorf("VirtualIp requires routing mode")
	}
	if (pool != nil) == (e.virtual != nil) {
		return nil
	}
	var next *aliases
	var reserved netip.Prefix
	if pool != nil {
		if err := checkVirtualIP(pool, local); err != nil {
			return err
		}
		next = &aliases{pool: pool, sink: sink, source: source, local: local}
		reserved = virtualip.Prefix
	}
	previous, cfg, store := e.virtual, e.cfg, e.store
	e.cfg = cfg.WithQuestionNegations(next != nil)
	e.store = store.ForVirtualIP(e.cfg, reserved)
	e.virtual = next
	if !e.built {
		return nil
	}
	if err := e.rebuild(); err != nil {
		e.virtual, e.cfg, e.store = previous, cfg, store
		if restore := e.rebuild(); restore != nil {
			return fmt.Errorf("%w (restoring routes: %v)", err, restore)
		}
		return err
	}
	return nil
}

func (e *Engine) VirtualIPEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.virtual != nil
}

// An earlier subnet still wins against a domain even when the kernel sees an
// alias instead of the real destination. A default is weaker than any subnet.
func (e *Engine) nameRoute(v rules.View, real netip.Addr, names []string) rules.Action {
	name, ip := e.cfg.MatchChainFor(v, names), e.cfg.MatchAddrFor(v, real)
	if ip.Index < name.Index {
		return ip.Action
	}
	return name.Action
}

func (e *Engine) realRoute(v rules.View, real netip.Addr) rules.Action {
	if a := e.store.EffectiveFor(v, real); a != nil {
		return *a
	}
	return e.cfg.MatchAddrFor(v, real).Action
}

func protected(a rules.Action) bool { return a.Strict || a.Exit == rules.None }

// Split only ordinary decisions. Keep existing IP-wide restrictions on
// protected destinations, including restrictions added after a lease was issued.
func (e *Engine) conflict(real netip.Addr, names []string) bool {
	if !e.store.SharedWithOther(real, names[0]) {
		return false
	}
	conflict := false
	for _, v := range append(e.store.Views(), 0) {
		want, current := e.nameRoute(v, real, names), e.realRoute(v, real)
		if protected(want) || protected(current) {
			return false
		}
		if want != current {
			conflict = true
		}
	}
	return conflict
}

func (e *Engine) aliasRoutes(l virtualip.Lease) map[rules.View]rules.Action {
	actions := map[rules.View]rules.Action{}
	for _, v := range append(e.store.Views(), 0) {
		a := e.nameRoute(v, l.Real, l.Names)
		if current := e.realRoute(v, l.Real); current.Exit == rules.None || current.Strict && !protected(a) {
			a = current
		}
		actions[v] = a
	}
	return actions
}

func (e *Engine) aliasEntries(entries []claims.Entry) []claims.Entry {
	f := e.virtual
	f.byReal = make(map[netip.Addr][]netip.Addr)
	f.routes = make(map[netip.Addr]map[rules.View]rules.Action)
	f.pool.Each(func(a netip.Addr, l virtualip.Lease) {
		f.byReal[l.Real] = append(f.byReal[l.Real], a)
		f.routes[a] = e.aliasRoutes(l)
		for v, act := range f.routes[a] {
			entries = append(entries, claims.Entry{View: v, Addr: a, Action: act})
		}
	})
	return entries
}

// Revisit only aliases whose policy may have changed.
func (e *Engine) aliasChanges(ch []claims.Change, addrs []netip.Addr) []claims.Change {
	f := e.virtual
	for _, addr := range addrs {
		l, ok := f.pool.Lookup(addr)
		if !ok {
			continue
		}
		next := e.aliasRoutes(l)
		for v, act := range next {
			old, ok := f.routes[addr][v]
			if ok && act == old {
				continue
			}
			c := claims.Change{View: v, Addr: addr, New: &act}
			if ok {
				c.Old = &old
			}
			ch = append(ch, c)
		}
		f.routes[addr] = next
	}
	return ch
}

func (e *Engine) refreshAliases(ch []claims.Change) []claims.Change {
	if e.virtual == nil || len(e.virtual.byReal) == 0 {
		return ch
	}
	seen := map[netip.Addr]bool{}
	for _, c := range ch {
		if aa := e.virtual.byReal[c.Addr]; len(aa) > 0 && !seen[c.Addr] {
			seen[c.Addr] = true
			ch = e.aliasChanges(ch, aa)
		}
	}
	return ch
}

func (e *Engine) expireAliases(now time.Time, ch []claims.Change) []claims.Change {
	f := e.virtual
	gone := f.pool.Expire(now)
	if len(gone) == 0 {
		return ch
	}
	for _, addr := range gone {
		for v, act := range f.routes[addr] {
			ch = append(ch, claims.Change{View: v, Addr: addr, Old: &act})
		}
		delete(f.routes, addr)
	}
	for r, aa := range f.byReal {
		aa = slices.DeleteFunc(aa, func(a netip.Addr) bool { _, ok := f.routes[a]; return !ok })
		if len(aa) == 0 {
			delete(f.byReal, r)
		} else {
			f.byReal[r] = aa
		}
	}
	if err := f.sink.SetAliases(f.pool.Translations()); err != nil {
		e.dirty = true
		e.stats.ApplyErrors++
		e.logf("VirtualIp expiry failed: %v", err)
	}
	return ch
}

// split prepares one all-or-nothing DNS edit. No virtual IP is sent until the
// lease, DNAT mapping and route for every device view are all installed.
func (e *Engine) split(now time.Time, raw []byte, u ippkt.UDP, m *dnsmsg.Message, names []string, addrs []netip.Addr, ttl time.Duration) ([]byte, []netip.Addr) {
	f := e.virtual
	if !e.built || e.dirty {
		return nil, addrs
	}
	// POSTROUTING can also see replies from third-party resolvers. Only
	// modify responses sent by one of the router's own addresses.
	if !slices.ContainsFunc(f.local, func(p netip.Prefix) bool { return p.Addr() == u.Src }) {
		return nil, addrs
	}
	// A short TTL on a different RR must not shorten a cached alias.
	for _, rr := range m.Answers {
		if rr.Type == dnsmsg.TypeA || len(rr.Hints) != 0 {
			ttl = max(ttl, time.Duration(rr.TTL)*time.Second)
		}
	}
	for _, ip := range addrs {
		for _, p := range f.local {
			if p.Contains(ip) {
				return nil, addrs
			}
		}
	}
	plan, err := f.pool.Plan(now, names, addrs, ttl, func(real netip.Addr) bool { return e.conflict(real, names) })
	if err != nil {
		f.skipped++
		return nil, addrs
	}
	if len(plan.Replacements) == 0 {
		return nil, addrs
	}
	payload := m.RewriteIPv4(u.Payload, plan.Replacements)
	packet := u.ReplacePayload(raw, payload)
	if packet == nil {
		f.skipped++
		return nil, addrs
	}
	if len(plan.Updates) > 0 {
		before := f.pool.Len()
		if err := f.pool.Commit(plan); err != nil {
			f.failed++
			e.logf("VirtualIp persistence failed: %v", err)
			return nil, addrs
		}
		if f.pool.Len() != before {
			if err := f.sink.SetAliases(f.pool.Translations()); err != nil {
				f.failed++
				e.dirty = true
				e.stats.ApplyErrors++
				e.logf("VirtualIp DNAT failed: %v", err)
				return nil, addrs
			}
		}
		var updated []netip.Addr
		for _, l := range plan.Updates {
			addr := l.Addr()
			if f.routes[addr] == nil {
				f.byReal[l.Real] = append(f.byReal[l.Real], addr)
			}
			updated = append(updated, addr)
		}
		e.apply(e.aliasChanges(nil, updated), "VirtualIp "+names[0])
		if e.dirty {
			f.failed++
			return nil, addrs
		}
	}
	f.rewritten++
	real := slices.DeleteFunc(addrs, func(a netip.Addr) bool { return plan.Replacements[a].IsValid() })
	return packet, real
}

func (e *Engine) aliasInfo(b *strings.Builder, subject string, now time.Time) bool {
	if e.virtual == nil {
		return false
	}
	count := 0
	e.virtual.pool.Each(func(a netip.Addr, l virtualip.Lease) {
		if subject != a.String() && subject != l.Real.String() && subject != l.Names[0] {
			return
		}
		count++
		if count > 8 {
			return
		}
		fmt.Fprintf(b, "VirtualIp: %s → %s → %s (%s left)\n", strings.Join(l.Names, " → "), a, l.Real, ago(time.Unix(l.Until, 0).Sub(now)))
		for _, v := range append([]rules.View{0}, e.store.Views()...) {
			if act, ok := e.virtual.routes[a][v]; ok {
				label := e.cfg.ViewName(v)
				if v == 0 {
					label = "default devices"
				}
				fmt.Fprintf(b, "  %s: %s\n", label, act)
			}
		}
	})
	if count > 8 {
		fmt.Fprintf(b, "and %d more VirtualIp addresses\n", count-8)
	}
	return count != 0
}
