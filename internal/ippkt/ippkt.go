// Package ippkt extracts the UDP payload from an IPv4 or IPv6 packet.
package ippkt

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var (
	ErrNotUDP    = errors.New("not UDP over IP")
	ErrFragment  = errors.New("IP packet fragment")
	ErrTruncated = errors.New("truncated packet")
)

const protoUDP = 17

type UDP struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Payload          []byte // points into the original buffer
}

// ParseUDP parses a packet that starts with an IP header. IPv6 extension headers are not supported.
func ParseUDP(b []byte) (UDP, error) {
	if len(b) < 20 {
		return UDP{}, ErrTruncated
	}
	var u UDP
	var seg []byte
	switch b[0] >> 4 {
	case 4:
		if b[9] != protoUDP {
			return UDP{}, ErrNotUDP
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || total < ihl || total > len(b) {
			return UDP{}, ErrTruncated
		}
		// The "more fragments" bit or a non-zero offset: this is a fragment and may lack the UDP header.
		if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			return UDP{}, ErrFragment
		}
		u.Src, u.Dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		seg = b[ihl:total]
	case 6:
		if len(b) < 40 {
			return UDP{}, ErrTruncated
		}
		if b[6] != protoUDP {
			return UDP{}, ErrNotUDP
		}
		plen := int(binary.BigEndian.Uint16(b[4:]))
		if 40+plen > len(b) {
			return UDP{}, ErrTruncated
		}
		u.Src, u.Dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		seg = b[40 : 40+plen]
	default:
		return UDP{}, ErrNotUDP
	}
	if len(seg) < 8 {
		return UDP{}, ErrTruncated
	}
	ulen := int(binary.BigEndian.Uint16(seg[4:]))
	if ulen < 8 || ulen > len(seg) {
		return UDP{}, ErrTruncated
	}
	u.SrcPort, u.DstPort = binary.BigEndian.Uint16(seg[0:]), binary.BigEndian.Uint16(seg[2:])
	u.Payload = seg[8:ulen]
	return u, nil
}

// ReplacePayload returns a complete packet for an NFQUEUE verdict. The payload
// is the same size, so the IP header (including its checksum) stays intact.
// Recompute the UDP checksum even with transmit checksum offload.
func (u UDP) ReplacePayload(raw, payload []byte) []byte {
	if len(payload) != len(u.Payload) || len(raw) < 28+len(payload) {
		return nil
	}
	start := 40
	pseudo := 8
	if u.Src.Is4() {
		start = int(raw[0]&15) * 4
		pseudo = 12
		if start < 20 || int(binary.BigEndian.Uint16(raw[2:])) != len(raw) {
			return nil
		}
	} else if len(raw) < 48 || 40+int(binary.BigEndian.Uint16(raw[4:])) != len(raw) {
		return nil
	}
	if start+8+len(payload) != len(raw) {
		return nil
	}
	out := append([]byte(nil), raw...)
	seg := out[start:]
	copy(seg[8:], payload)
	seg[6], seg[7] = 0, 0
	sum := uint32(protoUDP + len(seg))
	end := 40
	if u.Src.Is4() {
		end = 20
	}
	for _, p := range [][]byte{raw[pseudo:end], seg} {
		for len(p) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(p))
			p = p[2:]
		}
		if len(p) > 0 {
			sum += uint32(p[0]) << 8
		}
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	check := ^uint16(sum)
	if check == 0 {
		check = 65535
	}
	binary.BigEndian.PutUint16(seg[6:], check)
	return out
}
