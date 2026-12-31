//go:build !linux && !darwin

package pool

import "errors"

// A pool runs on Linux and macOS only so far.
func freeBytes(string) (uint64, error) {
	return 0, errors.New("pool: the free disk space can't be read on this system")
}
