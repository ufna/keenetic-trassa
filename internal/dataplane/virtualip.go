package dataplane

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

// Only the dedicated nat chain sees virtual destinations. A /20 dispatch keeps
// unrelated traffic out of the per-address rules, even for a full pool.
const virtualChain = "TRASSA_VIRTUALIP"
const buckets = 32

func bucket(i int) string { return virtualChain + "_" + strconv.Itoa(i) }

func virtualJump(lan string, source netip.Addr) []string {
	var args []string
	if source.IsValid() {
		args = append(args, "-s", source.String())
	}
	return append(args, "-i", lan, "-d", virtualip.Prefix.String(), "-m", "mark", "--mark", fmt.Sprintf("0x%x/%s", markBase, markMask), "-j", virtualChain)
}

func natScript(next, old map[netip.Addr]netip.Addr) string {
	var b strings.Builder
	b.WriteString("*nat\n")
	if old == nil {
		fmt.Fprintf(&b, ":%s - [0:0]\n", virtualChain)
		for i := 0; i < buckets; i++ {
			fmt.Fprintf(&b, ":%s - [0:0]\n", bucket(i))
		}
		for i := 0; i < buckets; i++ {
			fmt.Fprintf(&b, "-A %s -d 198.%d.%d.0/20 -g %s\n", virtualChain, 18+i/16, (i%16)*16, bucket(i))
		}
	}
	for a, dst := range next {
		if old[a] == dst {
			continue
		}
		ip := a.As4()
		fmt.Fprintf(&b, "-A %s -d %s -j DNAT --to-destination %s\n", bucket(int(ip[1]-18)*16+int(ip[2]>>4)), a, dst)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// SetAliases installs one batch before the DNS answer is returned. Most
// updates only append new destinations. Deletions use a full atomic swap.
func (r *Router) SetAliases(next map[netip.Addr]netip.Addr) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.layout == nil || !r.layout.virtual {
		return ErrMissing
	}
	if maps.Equal(next, r.aliases) {
		return nil
	}
	if len(next) > virtualip.Limit {
		return fmt.Errorf("too many aliases")
	}
	for a, dst := range next {
		if !virtualip.Prefix.Contains(a) || !virtualip.Public(dst) {
			return fmt.Errorf("invalid alias %s to %s", a, dst)
		}
	}
	old := r.aliases
	for a, dst := range old {
		if next[a] != dst {
			old = nil
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	if _, err := r.run.RunInput(ctx, natScript(next, old), "iptables-restore", "-n"); err != nil {
		return err
	}
	r.aliases = maps.Clone(next)
	return nil
}

// ConfigureAliases stages the translations for the next Rebuild. A nil
// snapshot disables the feature, an empty map starts with no leases.
func (r *Router) ConfigureAliases(snapshot map[netip.Addr]netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.aliases = snapshot
}

func (r *Router) buildNAT(ctx context.Context) error {
	if _, err := r.run.RunInput(ctx, natScript(r.aliases, nil), "iptables-restore", "-n"); err != nil {
		return err
	}
	args := virtualJump(r.lan, r.source)
	if _, err := r.run.Run(ctx, "iptables", append([]string{"-w", "-t", "nat", "-C", "PREROUTING"}, args...)...); err == nil {
		return nil
	}
	_, err := r.run.Run(ctx, "iptables", append([]string{"-w", "-t", "nat", "-A", "PREROUTING"}, args...)...)
	return err
}

// The firmware can clear individual chains while keeping the jump. Check the
// number of dispatch and translation rules with a single read of the table.
func (r *Router) checkNAT(ctx context.Context) error {
	if _, err := r.run.Run(ctx, "iptables", append([]string{"-w", "-t", "nat", "-C", "PREROUTING"}, virtualJump(r.lan, r.source)...)...); err != nil {
		return ErrMissing
	}
	out, err := r.run.Run(ctx, "iptables-save", "-t", "nat")
	if err != nil {
		return err
	}
	dispatch, translations := 0, 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-A "+virtualChain+" ") {
			dispatch++
		}
		if strings.HasPrefix(line, "-A "+virtualChain+"_") && strings.Contains(line, " -j DNAT ") {
			translations++
		}
	}
	if dispatch != buckets || translations != len(r.aliases) {
		return ErrMissing
	}
	return nil
}

func removeNAT(ctx context.Context, run InputRunner) error {
	out, err := run.Run(ctx, "iptables-save", "-t", "nat")
	if err != nil || !strings.Contains(out, ":"+virtualChain+" ") {
		return err
	}
	var b strings.Builder
	b.WriteString("*nat\n")
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-A PREROUTING ") && strings.HasSuffix(line, " -j "+virtualChain) {
			b.WriteString("-D" + line[2:] + "\n")
		}
	}
	fmt.Fprintf(&b, "-F %s\n-X %s\n", virtualChain, virtualChain)
	for i := 0; i < buckets; i++ {
		if strings.Contains(out, ":"+bucket(i)+" ") {
			fmt.Fprintf(&b, "-F %s\n-X %s\n", bucket(i), bucket(i))
		}
	}
	b.WriteString("COMMIT\n")
	_, err = run.RunInput(ctx, b.String(), "iptables-restore", "-n")
	return err
}
