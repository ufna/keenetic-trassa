package dnsmsg

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
)

func TestRewriteChainAndHints(t *testing.T) {
	a, b, c, d := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.18.0.2")
	pkt := build("a.ru", TypeHTTPS, 0x8180,
		rr{"a.ru", TypeCNAME, 70, wireName("edge.net")},
		rr{"edge.net", TypeA, 60, a.AsSlice()},
		rr{"edge.net", TypeA, 40, b.AsSlice()},
		rr{"edge.net", TypeHTTPS, 50, []byte{0, 1, 0, 0, 4, 0, 8, 203, 0, 113, 1, 203, 0, 113, 2}},
		rr{"other.net", TypeA, 20, a.AsSlice()})
	pkt[11] = 1
	pkt = append(pkt, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	orig := bytes.Clone(pkt)
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	out := m.RewriteIPv4(pkt, map[netip.Addr]netip.Addr{a: c, b: d})
	edited, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	names, addrs, ttl := edited.Resolve()
	if !slices.Equal(names, []string{"a.ru", "edge.net"}) || !slices.Equal(addrs, []netip.Addr{c, d}) || ttl != 40 ||
		!slices.Equal(edited.Answers[3].Hints, []netip.Addr{c, d}) || edited.Answers[4].Addr != a || !bytes.Equal(pkt, orig) {
		t.Fatalf("bad edit: %+v", edited)
	}
}

func TestRewriteRefusesSignedOrIncomplete(t *testing.T) {
	base := unhex(t, examplePacket)
	repl := map[netip.Addr]netip.Addr{netip.MustParseAddr("93.184.216.34"): netip.MustParseAddr("198.18.0.1")}
	for _, tc := range []struct {
		name  string
		flag  byte
		extra []byte
	}{
		{"plain", 0, nil}, {"AD", 32, nil}, {"CD", 16, nil}, {"OPT-DO", 0, []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}},
		{"RRSIG", 0, []byte{0, 0, 46, 0, 1, 0, 0, 0, 30, 0, 0}}, {"TSIG", 0, []byte{0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0}}, {"short", 0, []byte{0, 0, 41}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := bytes.Clone(base)
			b[3] |= tc.flag
			if tc.extra != nil {
				b[11] = 1
				b = append(b, tc.extra...)
			}
			m, err := Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			got := m.RewriteIPv4(b, repl)
			if (got != nil) != (tc.name == "plain") {
				t.Fatalf("edited: %x", got)
			}
		})
	}
}

func FuzzRewriteIPv4(f *testing.F) {
	f.Add(build("test.org", TypeA, 0x8180, rr{"test.org", TypeA, 60, []byte{1, 1, 1, 1}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		original := bytes.Clone(b)
		out := m.RewriteIPv4(b, map[netip.Addr]netip.Addr{netip.MustParseAddr("1.1.1.1"): netip.MustParseAddr("198.18.0.1")})
		if !bytes.Equal(original, b) {
			t.Fatal("edited original")
		}
		if out != nil {
			if _, err := Parse(out); err != nil || len(out) != len(b) {
				t.Fatal("invalid edit")
			}
		}
	})
}
