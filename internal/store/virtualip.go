package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The supervisor passes the words of args to trassa run. Use the same option
// for the page and the command line, including on an existing installation.
func (s *Store) virtualIPArgs() (bool, []byte, []string, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, "args"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil, nil, err
	}
	on := true
	var other []string
	for _, word := range strings.Fields(string(data)) {
		flag, value, hasValue := strings.Cut(word, "=")
		switch flag {
		case "-virtualip", "--virtualip", "-fakeip", "--fakeip":
			on = true
			if hasValue {
				if on, err = strconv.ParseBool(value); err != nil {
					return false, nil, nil, fmt.Errorf("invalid VirtualIp option %q", word)
				}
			}
		default:
			other = append(other, word)
		}
	}
	return on, data, other, nil
}

func (s *Store) VirtualIP() (bool, error) {
	on, _, _, err := s.virtualIPArgs()
	return on, err
}

// SetVirtualIP serializes updates with rule saves. The daemon changes its
// running configuration without touching the rules file or its history.
func (s *Store) SetVirtualIP(on bool, apply func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	old, original, args, err := s.virtualIPArgs()
	if err != nil {
		return err
	}
	path := filepath.Join(s.Dir, "args")
	if old != on {
		if !on {
			args = append(args, "-virtualip=false")
		}
		if err := writeAtomic(path, []byte(strings.Join(args, " ")+"\n")); err != nil {
			return err
		}
	}
	if err := apply(); err != nil {
		if old != on {
			var restore error
			if original == nil {
				restore = os.Remove(path)
				syncDir(s.Dir)
			} else {
				restore = writeAtomic(path, original)
			}
			if restore != nil {
				return fmt.Errorf("%w (could not restore args: %v)", err, restore)
			}
		}
		return err
	}
	return nil
}
