//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// errOwned says that another kelso-browserd has the state.
var errOwned = errors.New("another kelso-browserd uses this state")

// own makes this process the only one with the state, until the returned file is closed or the process ends. It comes
// before anything else: a second worker would otherwise remove the first one's browsers and sockets when it opens its
// backend, before it learns that it can't go on. Two states with the same -name on one Docker it can't tell apart.
func own(state string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(state, "kelso-browserd.lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // in the state
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errOwned
		}
		return nil, fmt.Errorf("the state's lock: %w", err)
	}
	return f, nil
}
