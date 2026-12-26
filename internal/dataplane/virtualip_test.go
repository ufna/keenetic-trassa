package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

func TestVirtualIpScopeAndUpdates(t *testing.T) {
	run := &scripted{fail: []string{"-t nat -C PREROUTING"}}
	r := NewRouter(run, "br0", netip.MustParseAddr("192.168.1.50"))
	cfg := cfgOf(t, oneExit)
	if err := r.SetAliases(nil); !errors.Is(err, ErrMissing) {
		t.Fatal("accepted aliases without layout")
	}
	r.ConfigureAliases(map[netip.Addr]netip.Addr{})
	if err := r.Rebuild(cfg, nil, nil); err != nil {
		t.Fatal(err)
	}
	commands := strings.Join(run.calls, "\n")
	if !strings.Contains(commands, "-t nat -A PREROUTING -s 192.168.1.50 -i br0 -d 198.18.0.0/15 -m mark --mark 0x54520000/0xffff0000 -j TRASSA_VIRTUALIP") || !strings.Contains(commands, "-d 198.18.0.0/15 -j DROP") {
		t.Fatalf("unscoped NAT or missing guard: %s", commands)
	}
	if !errors.Is(r.Reconcile(context.Background()), ErrMissing) {
		t.Fatal("missing NAT jump ignored")
	}
	a, b := netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.19.240.32")
	real := netip.MustParseAddr("203.0.113.7")
	run.calls = nil
	for _, invalid := range []map[netip.Addr]netip.Addr{{real: real}, {a: a}, {b: netip.MustParseAddr("192.168.1.1")}} {
		if err := r.SetAliases(invalid); err == nil {
			t.Fatal("accepted bad alias")
		}
	}
	next := map[netip.Addr]netip.Addr{a: real}
	for i := 0; i < 2; i++ {
		if err := r.SetAliases(next); err != nil {
			t.Fatal(err)
		}
	}
	next[b] = real
	run.fail = []string{"iptables-restore"}
	if err := r.SetAliases(next); err == nil {
		t.Fatal("missed restore failure")
	}
	run.fail = nil
	if err := r.SetAliases(next); err != nil {
		t.Fatal(err)
	}
	if len(run.calls) != 3 || run.calls[1] != run.calls[2] || strings.Contains(run.calls[2], a.String()) || !strings.Contains(run.calls[2], "-A TRASSA_VIRTUALIP_31 -d 198.19.240.32 -j DNAT --to-destination 203.0.113.7") {
		t.Fatalf("incremental restore: %v", run.calls)
	}
	delete(next, a)
	if err := r.SetAliases(next); err != nil {
		t.Fatal(err)
	}
	if len(run.calls) != 4 || strings.Contains(run.calls[3], a.String()) || !strings.Contains(run.calls[3], ":TRASSA_VIRTUALIP ") {
		t.Fatal("expiry did not replace chains")
	}
}

func TestVirtualIpFullPool(t *testing.T) {
	full := make(map[netip.Addr]netip.Addr)
	for i := 0; i < virtualip.Limit; i++ {
		full[(virtualip.Lease{ID: uint64(i)}).Addr()] = netip.MustParseAddr("203.0.113.7")
	}
	script := natScript(full, nil)
	run := &scripted{out: map[string]string{"iptables-save -t nat": script}}
	r := NewRouter(run, "br+", netip.Addr{})
	r.aliases = full
	if err := r.checkNAT(context.Background()); err != nil {
		t.Fatal(err)
	}
	run.out["iptables-save -t nat"] = strings.Replace(script, "-j DNAT", "-j RETURN", 1)
	if err := r.checkNAT(context.Background()); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing DNAT target: %v", err)
	}
	if strings.Count(script, " -g TRASSA_VIRTUALIP_") != buckets {
		t.Fatal("missing dispatch")
	}
	for i := 0; i < buckets; i++ {
		if count := strings.Count(script, "-A "+bucket(i)+" -d "); count != virtualip.Limit/buckets {
			t.Fatalf("bucket %d has %d entries", i, count)
		}
	}
}

func TestVirtualIpCleanup(t *testing.T) {
	run := &scripted{out: map[string]string{"iptables-save -t nat": `*nat
:TRASSA_VIRTUALIP - [0:0]
:TRASSA_VIRTUALIP_7 - [0:0]
:TRASSA_VIRTUALIP_OTHER - [0:0]
-A PREROUTING -i br0 -j TRASSA_VIRTUALIP
-A PREROUTING -i br1 -j TRASSA_VIRTUALIP_OTHER
COMMIT
`}}
	removeNAT(context.Background(), run)
	if len(run.calls) != 2 || !strings.Contains(run.calls[1], "-D PREROUTING -i br0 -j TRASSA_VIRTUALIP\n") || !strings.Contains(run.calls[1], "-X TRASSA_VIRTUALIP_7\n") || strings.Contains(run.calls[1], "OTHER") {
		t.Fatalf("unsafe cleanup %q", run.calls)
	}
}
