package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/ufna/keenetic-trassa/internal/ctl"
	"github.com/ufna/keenetic-trassa/internal/engine"
	"github.com/ufna/keenetic-trassa/internal/virtualip"
)

// Serialize opening a journal with switching the running engine. DNS continues
// using the previous policy until the new configuration is ready.
type virtualIPControl struct {
	mu        sync.Mutex
	eng       *engine.Engine
	source    netip.Addr
	statePath string
	warning   string
}

func (v *virtualIPControl) state() ctl.State {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := v.eng.State()
	st.VirtualIPError = v.warning
	return st
}

func (v *virtualIPControl) set(on bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if on == v.eng.VirtualIPEnabled() {
		v.warning = ""
		return nil
	}
	var pool *virtualip.Pool
	var prefixes []netip.Prefix
	if on {
		local, err := net.InterfaceAddrs()
		if err != nil {
			return err
		}
		for _, a := range local {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		path := v.statePath + ".virtualip"
		// Keep the address cursor and outstanding leases of the preview build.
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(v.statePath+".fakeip", path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		pool, err = virtualip.Open(path, time.Now())
		if err != nil {
			return err
		}
	}
	if err := v.eng.SetVirtualIP(pool, v.source, prefixes); err != nil {
		return err
	}
	v.warning = ""
	return nil
}

// An existing installation may have no DNAT support or use the reserved
// network. Keep its ordinary routing and show the reason on the page.
func (v *virtualIPControl) unavailable(err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.warning = fmt.Sprintf("VirtualIp is unavailable. %v", err)
}

func (v *virtualIPControl) resync() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	err := v.eng.Resync()
	if err == nil || !v.eng.VirtualIPEnabled() {
		return err
	}
	v.warning = fmt.Sprintf("VirtualIp could not install routing rules. %v", err)
	if err := v.eng.SetVirtualIP(nil, v.source, nil); err != nil {
		return err
	}
	return v.eng.Resync()
}
