package virtualip

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func want(netip.Addr) bool { return true }

func TestLeasePersistence(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "state.virtualip")
	open := func(at time.Time) *Pool {
		p, err := Open(path, at)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open(now)
	real := netip.MustParseAddr("203.0.113.7")
	plan := func(at time.Time, name string) Plan {
		b, err := p.Plan(at, []string{name}, []netip.Addr{real, real}, time.Minute, want)
		if err != nil || len(b.Replacements) != 1 {
			t.Fatalf("plan: %+v %v", b, err)
		}
		return b
	}
	batch := plan(now, "a.net")
	first := batch.Replacements[real]
	if p.Len() != 0 || !Prefix.Contains(first) || len(batch.Updates) != 1 {
		t.Fatal("plan must be speculative and deduplicate addresses")
	}
	if err := p.Commit(batch); err != nil {
		t.Fatal(err)
	}
	p = open(now)
	if got := plan(now.Add(time.Second), "a.net"); got.Replacements[real] != first || len(got.Updates) != 0 {
		t.Fatal("did not reuse durable lease")
	}
	p.size = compactAfter
	if err := p.Commit(plan(now.Add(14*time.Minute), "a.net")); err != nil {
		t.Fatal(err)
	}
	p = open(now.Add(16 * time.Minute))
	if _, ok := p.Lookup(first); !ok {
		t.Fatal("renewal lost on compaction")
	}
	if len(p.Expire(now.Add(31*time.Minute))) != 1 {
		t.Fatal("expiry failed")
	}
	p = open(now.Add(31 * time.Minute))
	if p.Len() != 0 || plan(now.Add(31*time.Minute), "b.net").Replacements[real] == first {
		t.Fatal("recycled an expired address after restart")
	}
}

func TestLimitsAndReservedAddresses(t *testing.T) {
	seen := map[netip.Addr]bool{}
	for i := 0; i < addressCount; i++ {
		addr := (Lease{ID: uint64(i)}).Addr()
		if !Prefix.Contains(addr) || seen[addr] {
			t.Fatalf("invalid allocation %s", addr)
		}
		seen[addr] = true
	}
	for _, s := range []string{"0.0.0.0", "10.77.0.5", "127.0.0.1", "169.254.1.2", "100.64.1.2", "224.0.0.1", "198.18.1.1", "::1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("accepted %s", s)
		}
	}
	p, err := Open(filepath.Join(t.TempDir(), "leases"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < Limit; i++ {
		p.put(Lease{ID: uint64(i), Real: ip, Names: []string{fmt.Sprintf("%d.example", i)}})
	}
	p.next = Limit
	if _, err := p.Plan(time.Now(), []string{"other.example"}, []netip.Addr{ip}, time.Minute, want); err == nil {
		t.Error("allowed overflow")
	}
}

func TestRejectInvalidJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases")
	for _, data := range []string{"{", "incomplete\n", fmt.Sprintf("{\"next\":1,\"leases\":[{\"id\":0,\"names\":[\"a.net\"],\"real\":\"127.0.0.1\",\"until\":%d}]}\n", time.Now().Unix()+100)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, time.Now()); err == nil {
			t.Fatal("accepted invalid journal")
		}
	}
}
