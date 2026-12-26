package nfq

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ufna/keenetic-trassa/internal/ctl"
	"github.com/ufna/keenetic-trassa/internal/dnsmsg"
	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

// TestSharedIPLab runs only inside the isolated network built by tools/sharedip-lab.sh.
// Two peers listen on the same address. Each returns its own label over TCP and UDP,
// so the client verifies the actual path rather than just the verdict of the rules.
func TestSharedIPLab(t *testing.T) {
	role := os.Getenv("TRASSA_SHARED_IP_LAB")
	if role == "" {
		t.Skip("run tools/sharedip-lab.sh in a Linux test environment")
	}
	if _, err := os.Stat("/run/trassa-shared-ip-lab"); err != nil {
		t.Fatal("missing private lab mount")
	}
	mode := os.Getenv("LAB_MODE")
	switch role {
	case "vpn", "direct":
		serveExit(t, role)
	case "firmware":
		c, err := net.ListenPacket("udp4", labDNS)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go answerLabDNS(c)
		srv, err := net.Listen("tcp4", "127.0.0.1:8079")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/run/trassa-shared-ip-lab/firmware", nil, 0600); err != nil {
			t.Fatal(err)
		}
		t.Fatal(http.Serve(srv, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rci/show/interface/Wireguard0" {
				io.WriteString(w, `{"id":"Wireguard0","index":0,"type":"Wireguard","link":"up","connected":"yes","wireguard":{"peer":[{"online":true}]}}`)
			} else {
				io.WriteString(w, `{"host":[]}`)
			}
		})))
	case "enable", "disable":
		sock := os.Getenv("TRASSA_SOCK")
		state := func() ctl.State {
			raw, err := ctl.Call(sock, "state", "", 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			var st ctl.State
			if err := json.Unmarshal([]byte(raw), &st); err != nil {
				t.Fatal(err)
			}
			return st
		}
		before := state()
		on := role == "enable"
		if before.VirtualIP == on {
			t.Fatal("unexpected initial mode")
		}
		if _, err := ctl.Call(sock, "virtualip", fmt.Sprint(on), 10*time.Second); err != nil {
			t.Fatal(err)
		}
		after := state()
		if after.VirtualIP != on || after.Started != before.Started || (after.VirtualIPCount > 0) != on {
			t.Fatalf("mode change failed: %+v", after)
		}
		t.Logf("VirtualIp %s without restart, %d active", role, after.VirtualIPCount)
	case "populate":
		now := time.Now()
		pool, err := virtualip.Open("/run/trassa-shared-ip-lab/state.virtualip", now)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < virtualip.Limit-1; {
			var addrs []netip.Addr
			for j := 0; j < 32 && i < virtualip.Limit-1; j++ {
				addrs = append(addrs, netip.AddrFrom4([4]byte{203, 0, 112, byte(j + 1)}))
				i++
			}
			plan, err := pool.Plan(now, []string{fmt.Sprintf("load%d.net", i)}, addrs, time.Minute, func(netip.Addr) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			if err := pool.Commit(plan); err != nil {
				t.Fatal(err)
			}
		}
	case "client":
		checkPaths(t, mode, os.Getenv("LAB_ORDER") == "reverse")
	default:
		t.Fatal("unknown lab role")
	}
}

const labDNS = "10.77.1.1:53"

func serveExit(t *testing.T, label string) {
	const dst = "203.0.113.7:443"
	tcp, err := net.Listen("tcp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, label)
			c.Close()
		}
	}()
	var b [32]byte
	for {
		_, client, err := udp.ReadFrom(b[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := udp.WriteTo([]byte(label), client); err != nil {
			t.Fatal(err)
		}
	}
}

func exchange(proto, dst string, query []byte) (string, error) {
	c, err := net.DialTimeout(proto, dst, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if proto == "tcp4" {
		b, err := io.ReadAll(c)
		return string(b), err
	}
	if _, err := c.Write(query); err != nil {
		return "", err
	}
	var b [512]byte
	n, err := c.Read(b[:])
	return string(b[:n]), err
}

func checkPaths(t *testing.T, mode string, reverse bool) {
	hosts := []string{"www.example.ru", "api.example.net"}
	if reverse {
		hosts[0], hosts[1] = hosts[1], hosts[0]
	}
	ips := map[string]netip.Addr{}
	const cache = "/run/trassa-shared-ip-lab/client-cache"
	if os.Getenv("LAB_CACHED") == "yes" {
		raw, err := os.ReadFile(cache)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &ips); err != nil {
			t.Fatal(err)
		}
	} else {
		for _, name := range hosts {
			query := []byte{0x42, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
			for _, label := range strings.Split(name, ".") {
				query = append(query, byte(len(label)))
				query = append(query, label...)
			}
			query = append(query, 0, 0, 1, 0, 1)
			reply, err := exchange("udp4", labDNS, query)
			if err != nil {
				t.Fatal(err)
			}
			m, err := dnsmsg.Parse([]byte(reply))
			if err != nil {
				t.Fatal(err)
			}
			_, a, _ := m.Resolve()
			if m.Question != name || len(a) != 1 {
				t.Fatalf("bad answer for %s: %v", name, m)
			}
			ips[name] = a[0]
		}
		raw, err := json.Marshal(ips)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if (ips[hosts[0]] == ips[hosts[1]]) != (mode == "legacy") {
		t.Fatalf("%s: unexpected DNS answers %v", mode, ips)
	}
	var wg sync.WaitGroup
	for _, host := range hosts {
		for _, proto := range []string{"tcp4", "udp4"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				path, err := exchange(proto, ips[host].String()+":443", []byte("check"))
				want := "direct"
				if policy := os.Getenv("LAB_POLICY"); policy != "" {
					if host == "www.example.ru" {
						if policy == "strict" {
							want = "vpn"
						} else {
							// The same client must still reach the other name
							// through direct while this address is blocked.
							if err == nil || path != "" {
								t.Errorf("%s let %s through %s", policy, proto, path)
							}
							t.Logf("%s %s blocked: %v", policy, proto, err)
							return
						}
					}
				} else if mode == "legacy" {
					// With the implicit default, only the VPN rule claims
					// the address. An explicit direct rule above it wins.
					if os.Getenv("LAB_RULES") == "implicit" {
						want = "vpn"
					}
				} else if host == "api.example.net" {
					want = "vpn"
				}
				t.Logf("%s reverse=%t %s %s %s -> %s", mode, reverse, host, proto, ips[host], path)
				if err != nil || path != want {
					t.Errorf("%s via %s: want %s, got %q (%v)", host, proto, want, path, err)
				}
			}()
		}
	}
	wg.Wait()
	if load := os.Getenv("LAB_BENCH"); load != "" {
		// Fresh source ports exercise conntrack and DNAT for new connections.
		// Measure the same destination and interface in both runs.
		const rounds = 500
		for _, proto := range []string{"tcp4", "udp4"} {
			dst := ips["www.example.ru"].String() + ":443"
			start := time.Now()
			for i := 0; i < rounds; i++ {
				path, err := exchange(proto, dst, []byte("check"))
				if err != nil || path != "direct" {
					t.Fatalf("%s via %s: %q, %v", dst, proto, path, err)
				}
			}
			t.Logf("%s DNAT entries, %d %s exchanges: %s per exchange", load, rounds, proto, time.Since(start)/rounds)
		}
	}
}

// Answer the fixture's single A question over IPv4. No other records or EDNS.
func answerLabDNS(c net.PacketConn) {
	for {
		var buf [512]byte
		n, addr, err := c.ReadFrom(buf[:])
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		a := buf[:n]
		a[2], a[3], a[7] = 0x81, 0x80, 1
		a = append(a, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7)
		if _, err := c.WriteTo(a, addr); err != nil {
			return
		}
	}
}
