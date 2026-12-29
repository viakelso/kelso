//go:build unix

package cputime

import (
	"syscall"
	"testing"
	"time"
)

// Now returns the user and system CPU time the process has used so far, across all its threads (the garbage
// collector's included).
func Now(t testing.TB) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatalf("getrusage: %v", err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
