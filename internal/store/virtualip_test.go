package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVirtualIPOption(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	path := filepath.Join(s.Dir, "args")
	check := func(want bool) {
		t.Helper()
		on, err := (&Store{Dir: s.Dir}).VirtualIP()
		if err != nil || on != want {
			t.Fatalf("setting %t, %v, want %t", on, err, want)
		}
	}
	check(true)
	reject := errors.New("no NAT")
	if err := s.SetVirtualIP(false, func() error { return reject }); !errors.Is(err, reject) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("args created by failed update")
	}
	const args = "-route -source 192.168.1.50 -lan br0"
	if err := os.WriteFile(path, []byte(args+" -fakeip\n"), 0644); err != nil {
		t.Fatal(err)
	}
	check(true)
	for _, want := range []bool{false, false, true, true} {
		called := false
		if err := s.SetVirtualIP(want, func() error { called = true; check(want); return nil }); err != nil || !called {
			t.Fatal("apply", err)
		}
		check(want)
		expected := args
		if !want {
			expected += " -virtualip=false"
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != expected+"\n" {
			t.Fatalf("args %q, %v", data, err)
		}
	}
}
