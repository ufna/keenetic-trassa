package engine

import (
	"bytes"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ufna/keenetic-trassa/internal/dnsmsg"
	"github.com/ufna/keenetic-trassa/internal/ippkt"
	"github.com/ufna/keenetic-trassa/internal/rules"
	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

const splitBase = "exit vpn = W\ndefault direct\n"
const splitRules = splitBase + "*.ru -> direct\n!*.ru -> vpn\n"
const shared = "203.0.113.7"

type splitSink struct {
	fakeSink
	aliases map[netip.Addr]netip.Addr
	failNAT bool
	calls   int
}

func (s *splitSink) ConfigureAliases(snapshot map[netip.Addr]netip.Addr) {
	s.calls++
	s.aliases = snapshot
}

func (s *splitSink) SetAliases(m map[netip.Addr]netip.Addr) error {
	s.calls++
	if s.failNAT {
		return errors.New("DNAT unavailable")
	}
	s.aliases = maps.Clone(m)
	return nil
}

func splitEngine(t *testing.T, src, path string, source netip.Addr) (*Engine, *splitSink) {
	t.Helper()
	pool, err := virtualip.Open(path, t0)
	if err != nil {
		t.Fatal(err)
	}
	sink := &splitSink{}
	e := New(config(t, src), sink, t.Logf, t0)
	if err := e.SetVirtualIP(pool, source, []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}); err != nil {
		t.Fatal(err)
	}
	if err := e.Resync(); err != nil {
		t.Fatal(err)
	}
	return e, sink
}

func readSplit(t *testing.T, packet []byte) []netip.Addr {
	t.Helper()
	u, err := ippkt.ParseUDP(packet)
	if err != nil {
		t.Fatal(err)
	}
	m, err := dnsmsg.Parse(u.Payload)
	if err != nil {
		t.Fatal(err)
	}
	_, a, _ := m.Resolve()
	return a
}

func TestSplitOrder(t *testing.T) {
	for _, src := range []string{splitRules, splitBase + "!*.ru -> vpn\n"} {
		for _, reverse := range []bool{false, true} {
			path := filepath.Join(t.TempDir(), "leases")
			e, s := splitEngine(t, src, path, netip.Addr{})
			a, b, want := "a.ru", "b.net", "vpn"
			if reverse {
				a, b, want = b, a, "direct"
			}
			if e.HandlePacket(t0, answer(a, shared)) != nil {
				t.Fatal("changed the first answer")
			}
			raw := answer(b, shared)
			before := bytes.Clone(raw)
			alias := readSplit(t, e.HandlePacket(t0, raw))[0]
			if !bytes.Equal(raw, before) || s.aliases[alias].String() != shared || e.virtual.routes[alias][0].Exit != want {
				t.Fatalf("alias %s: %v", alias, s.aliases)
			}
			calls, changes := s.calls, len(s.got)
			if x := readSplit(t, e.HandlePacket(t0.Add(time.Minute), raw))[0]; x != alias || s.calls != calls || len(s.got) != changes {
				t.Fatal("repeat changed kernel state")
			}
			if e.HandlePacket(t0, answer(a, shared)) != nil {
				t.Fatal("moved the primary address")
			}
			for _, subj := range []string{shared, alias.String(), b} {
				if txt, err := e.Why(subj, t0); err != nil || !strings.Contains(txt, "VirtualIp: "+b+" → "+alias.String()+" → "+shared) {
					t.Errorf("why %s: %s (%v)", subj, txt, err)
				}
			}
			e.Tick(t0.Add(17 * time.Minute))
			if len(s.aliases) != 0 || len(e.virtual.routes) != 0 || len(e.virtual.byReal) != 0 {
				t.Fatal("alias not expired")
			}
		}
	}
}

func TestSplitChainMultipleAndSigned(t *testing.T) {
	e, s := splitEngine(t, splitRules, filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	e.HandlePacket(t0, answer("one.ru", shared, "203.0.113.8"))
	pkt := dns("two.net", 0x8180, rr{"two.net", 5, 60, wireName("cdn.example")}, a("cdn.example", 60, shared), a("cdn.example", 300, "203.0.113.8"), a("cdn.example", 300, "203.0.113.9"))
	res := readSplit(t, e.HandlePacket(t0, ipv4(53, pkt)))
	if len(res) != 3 || len(s.aliases) != 2 || res[2].String() != "203.0.113.9" || s.calls != 2 {
		t.Fatalf("multi-A: %v, %v", res, s.aliases)
	}
	pkt[3] |= 32
	if e.HandlePacket(t0, ipv4(53, pkt)) != nil {
		t.Error("changed an authenticated answer")
	}
	if e.HandlePacket(t0, answer("three.net", "192.168.1.1")) != nil {
		t.Error("changed a private address")
	}
}

func TestSplitProtectionAndDevices(t *testing.T) {
	src := splitBase + "device tv = 192.168.1.94\nlock.net -> vpn strict for tv\nstop.net -> none\na.ru -> direct\nb.net -> vpn for tv\n"
	e, s := splitEngine(t, src, filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	e.HandlePacket(t0, answer("a.ru", shared))
	addr := readSplit(t, e.HandlePacket(t0, answer("b.net", shared)))[0]
	if r := e.virtual.routes[addr]; r[0].Exit != "direct" || r[1].Exit != "vpn" {
		t.Fatalf("device routes %v", r)
	}
	if got := e.HandlePacket(t0, answer("lock.net", shared)); got != nil {
		t.Fatal("split a strict destination")
	}
	if r := e.virtual.routes[addr]; !r[1].Strict || r[0].Strict {
		t.Fatalf("cached alias ignored strict: %v", r)
	}
	if got := e.HandlePacket(t0, answer("stop.net", shared)); got != nil {
		t.Fatal("split a blocked destination")
	}
	if r := e.virtual.routes[addr]; r[0].Exit != rules.None || !r[1].Strict {
		t.Fatalf("device protections: %v", r)
	}
	if err := e.Reload(config(t, splitBase+"203.0.113.0/24 -> none\nb.net -> vpn\n")); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.rebuilt, addr.String()+" none") {
		t.Fatalf("earlier real subnet ignored: %v", s.rebuilt)
	}
	if err := e.Reload(config(t, splitBase+"b.net -> vpn strict\n")); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.rebuilt, addr.String()+" vpn strict") {
		t.Fatalf("strict on reload: %v", s.rebuilt)
	}
}

func TestSplitFailure(t *testing.T) {
	for _, failNAT := range []bool{true, false} {
		e, s := splitEngine(t, splitRules, filepath.Join(t.TempDir(), "leases"), netip.Addr{})
		e.HandlePacket(t0, answer("a.ru", shared))
		s.failNAT, s.fail = failNAT, !failNAT
		if e.HandlePacket(t0, answer("b.net", shared)) != nil || !e.NeedsResync() {
			t.Fatal("handed out a broken mapping")
		}
		s.failNAT, s.fail = false, false
		if err := e.Resync(); err != nil {
			t.Fatal(err)
		}
		if got := readSplit(t, e.HandlePacket(t0, answer("b.net", shared))); len(s.aliases) != 1 || s.aliases[got[0]].String() != shared {
			t.Fatal("failed to restore mapping")
		}
	}
}

func TestSplitWriteErrorAndLocalOverlap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.virtualip")
	e, s := splitEngine(t, splitRules, path, netip.Addr{})
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	e.HandlePacket(t0, answer("a.ru", shared))
	if e.HandlePacket(t0, answer("b.net", shared)) != nil || len(s.aliases) != 0 || e.virtual.pool.Len() != 0 || e.virtual.failed != 1 {
		t.Fatal("published despite persistence failure")
	}
	other := New(config(t, splitRules), s, t.Logf, t0)
	if err := other.SetVirtualIP(e.virtual.pool, netip.Addr{}, []netip.Prefix{netip.MustParsePrefix("198.19.5.1/24")}); err == nil {
		t.Fatal("overlapping interface accepted")
	}
}

func TestSplitCNAMEChangeAlone(t *testing.T) {
	e, _ := splitEngine(t, splitBase+"cdn.net -> vpn\n", filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	e.HandlePacket(t0, answer("a.ru", shared))
	if got := e.HandlePacket(t0, chain("a.ru", 1, "cdn.net", shared)); got != nil || e.realRoute(0, netip.MustParseAddr(shared)).Exit != "vpn" {
		t.Fatal("ordinary CNAME update created a split")
	}
}

func TestSplitScope(t *testing.T) {
	e, _ := splitEngine(t, splitBase+"!*.ru -> vpn\n", filepath.Join(t.TempDir(), "leases"), netip.MustParseAddr("192.168.1.94"))
	e.HandlePacket(t0, answer("a.ru", shared))
	if e.HandlePacket(t0, answer("b.net", shared)) == nil {
		t.Fatal("selected client did not get an alias")
	}
	other := answer("b.net", shared)
	copy(other[16:20], []byte{192, 168, 1, 8})
	if e.HandlePacket(t0, other) != nil || e.realRoute(0, netip.MustParseAddr(shared)).Exit != "direct" {
		t.Fatal("unselected client affected routing")
	}
	e.HandlePacket(t0, answer("b.net", "198.18.5.1"))
	if e.store.Known(netip.MustParseAddr("198.18.5.1")) {
		t.Fatal("accepted a DNS claim for the alias range")
	}
}

func TestImplicitExclusionWithCNAME(t *testing.T) {
	src := splitBase + "named.example -> vpn\n!*.ru -> vpn\n"
	old := config(t, src)
	if old.MatchChain([]string{"example.ru", "cdn.net"}).Action.Exit != "vpn" {
		t.Fatal("ordinary mode changed")
	}
	e, _ := splitEngine(t, src, filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	for i := 0; i < 2; i++ {
		if i > 0 {
			if err := e.Reload(old); err != nil {
				t.Fatal(err)
			}
		}
		if e.cfg.MatchChain([]string{"example.ru", "named.example"}).Action.Exit != "vpn" {
			t.Fatal("dropped explicit CNAME rule")
		}
		if e.HandlePacket(t0, chain("example.ru", 1, "cdn.net", shared)) != nil || e.realRoute(0, netip.MustParseAddr(shared)).Exit != "direct" {
			t.Fatal("CNAME bypassed exclusion")
		}
		if e.HandlePacket(t0, chain("video.com", 1, "cdn.net", shared)) == nil {
			t.Fatal("expected alias for second name")
		}
	}
	if old.MatchChain([]string{"example.ru", "cdn.net"}).Action.Exit != "vpn" {
		t.Fatal("mutated caller config")
	}
}

func TestVirtualIpScopeAndSafety(t *testing.T) {
	e, _ := splitEngine(t, splitRules, filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	for _, ip := range []string{"198.18.5.1", "127.0.0.1", "192.168.1.1", "100.64.1.2"} {
		if e.HandlePacket(t0, answer("a.ru", ip)) != nil || e.HandlePacket(t0, answer("b.net", ip)) != nil {
			t.Fatalf("edited %s", ip)
		}
	}
	e.HandlePacket(t0, answer("a.ru", shared))
	foreign := answer("b.net", shared)
	copy(foreign[12:16], []byte{1, 1, 1, 1})
	if e.HandlePacket(t0, foreign) != nil {
		t.Fatal("rewrote external resolver's answer")
	}
}

func BenchmarkVirtualIpCached(b *testing.B) {
	cfg, _ := rules.Load(splitRules, nil)
	sink := &splitSink{}
	e := New(cfg, sink, func(string, ...any) {}, time.Now())
	pool, err := virtualip.Open(filepath.Join(b.TempDir(), "leases"), time.Now())
	if err != nil {
		b.Fatal(err)
	}
	if err = e.SetVirtualIP(pool, netip.Addr{}, []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}); err != nil {
		b.Fatal(err)
	}
	if err = e.Resync(); err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	e.HandlePacket(now, answer("a.ru", shared))
	pkt := answer("b.net", shared)
	e.HandlePacket(now, pkt)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e.HandlePacket(now, pkt) == nil {
			b.Fatal("no alias")
		}
	}
}

func TestVirtualIPLiveSwitchAndRollback(t *testing.T) {
	e, s := splitEngine(t, splitBase+"!*.ru -> vpn\n", filepath.Join(t.TempDir(), "leases"), netip.Addr{})
	e.HandlePacket(t0, answer("a.ru", shared))
	alias := readSplit(t, e.HandlePacket(t0, answer("b.net", shared)))[0]
	pool, local := e.virtual.pool, e.virtual.local
	s.fail = true
	if err := e.SetVirtualIP(nil, netip.Addr{}, nil); err == nil || !e.VirtualIPEnabled() {
		t.Fatal("lost original mode on failure")
	}
	s.fail = false
	if err := e.Resync(); err != nil {
		t.Fatal(err)
	}
	if s.aliases[alias].String() != shared || e.realRoute(0, netip.MustParseAddr(shared)).Exit != "direct" {
		t.Fatal("lost routes on rollback")
	}
	if err := e.SetVirtualIP(nil, netip.Addr{}, nil); err != nil {
		t.Fatal(err)
	}
	if e.State().VirtualIP || s.aliases != nil || e.cfg.MatchChain([]string{"example.ru", "cdn.net"}).Action.Exit != "vpn" {
		t.Fatal("off still active")
	}
	if err := e.SetVirtualIP(pool, netip.Addr{}, local); err != nil {
		t.Fatal(err)
	}
	if st := e.State(); !st.VirtualIP || st.VirtualIPCount != 1 || s.aliases[alias].String() != shared {
		t.Fatal("lost journal on re-enable")
	}
}
