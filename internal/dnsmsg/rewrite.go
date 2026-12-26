package dnsmsg

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// RewriteIPv4 edits a private copy of a complete response. Only A RDATA at the
// end of the CNAME chain and ipv4hint values on that chain may change. Parse
// normally ignores the other sections, so walk the whole packet here before
// allowing a replacement. A refusal leaves the original bytes intact.
func (m *Message) RewriteIPv4(b []byte, replace map[netip.Addr]netip.Addr) []byte {
	if len(b) < 12 || len(replace) == 0 || !m.Response || m.Truncated || m.RCode != 0 ||
		binary.BigEndian.Uint16(b[2:])&0x7870 != 0 { // non-query opcode, reserved flag, AD or CD
		return nil
	}
	switch m.QType {
	case TypeA, TypeSVCB, TypeHTTPS:
	default:
		return nil
	}
	_, off, err := readName(b, 12)
	if err != nil || off+4 > len(b) || binary.BigEndian.Uint16(b[off+2:]) != 1 {
		return nil
	}
	off += 4
	names, addrs, _ := m.Resolve()
	// Refuse contradictory CNAME answers, including loops.
	for _, rr := range m.Answers {
		if rr.Type == TypeCNAME {
			if i := slices.Index(names, rr.Name); i >= 0 && (i+1 == len(names) || names[i+1] != rr.Target) {
				return nil
			}
		}
	}
	out := slices.Clone(b)
	seen := make(map[netip.Addr]bool)
	edit := func(i int) {
		old := netip.AddrFrom4([4]byte(b[i : i+4]))
		if a, ok := replace[old]; ok && a.Is4() {
			copy(out[i:i+4], a.AsSlice())
			seen[old] = true
		}
	}
	opt := false
	for section := 0; section < 3; section++ {
		count := int(binary.BigEndian.Uint16(b[6+2*section:]))
		for i := 0; i < count; i++ {
			owner, next, err := readName(b, off)
			if err != nil || next+10 > len(b) {
				return nil
			}
			typ := binary.BigEndian.Uint16(b[next:])
			class := binary.BigEndian.Uint16(b[next+2:])
			ttl := binary.BigEndian.Uint32(b[next+4:])
			rd := next + 10
			off = rd + int(binary.BigEndian.Uint16(b[next+8:]))
			if off > len(b) {
				return nil
			}
			// Only plain IN responses with an optional EDNS0 record.
			// Reject DNSSEC, TSIG, SIG(0) and unknown record formats.
			if typ == 41 {
				if section != 2 || owner != "" || opt || ttl != 0 {
					return nil
				} // includes DO
				opt = true
				for p := rd; p < off; {
					if p+4 > off {
						return nil
					}
					p += 4 + int(binary.BigEndian.Uint16(b[p+2:]))
					if p > off {
						return nil
					}
				}
				continue
			}
			if class != 1 {
				return nil
			}
			switch typ {
			case TypeA:
				if off-rd != 4 {
					return nil
				}
				if section == 0 && owner == names[len(names)-1] {
					edit(rd)
				}
			case TypeAAAA:
				if off-rd != 16 {
					return nil
				}
			case TypeCNAME:
				if _, end, err := readName(b, rd); err != nil || end != off {
					return nil
				}
			case TypeHTTPS, TypeSVCB:
				if !walkHints(b, rd, off, true, func(pos int) {
					if section == 0 && slices.Contains(names, owner) {
						edit(pos)
					}
				}) {
					return nil
				}
			default:
				return nil
			}
		}
	}
	if off != len(b) || len(seen) != len(replace) {
		return nil
	}
	// A malformed compression pointer could point into an address field.
	// Verify the name chain and the exact resulting addresses before use.
	edited, err := Parse(out)
	if err != nil {
		return nil
	}
	chain, got, _ := edited.Resolve()
	if !slices.Equal(chain, names) || len(got) != len(addrs) {
		return nil
	}
	for i, a := range addrs {
		if replacement, ok := replace[a]; ok {
			a = replacement
		}
		if got[i] != a {
			return nil
		}
	}
	return out
}
