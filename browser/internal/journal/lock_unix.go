//go:build unix

package journal

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lock makes this process the only one with the folder, on a local disk: a network disk may keep the lock to one machine,
// or have none. The kernel ends it when the file is closed everywhere, so a crash leaves none behind. A child process must
// not get the file, or it would hold the lock for as long as it lives. Go closes it for every program that os/exec starts.
func lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // in the journal's own folder
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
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
			return nil, ErrOwner
		}
		return nil, fmt.Errorf("journal: %w", err)
	}
	return f, nil
}
