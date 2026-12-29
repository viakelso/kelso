// Package cputime measures the CPU time a test spends, for tests that bound how much work something does (the
// linear-time bounds on hostile bodies). Unlike wall-clock time it does not grow when the host is loaded: a
// shared machine running other processes delays the test, but does not make it do more work.
package cputime

import (
	"testing"
	"time"
)

// Since returns the CPU time the process used since start, a value from Now.
func Since(t testing.TB, start time.Duration) time.Duration {
	t.Helper()
	return Now(t) - start
}
