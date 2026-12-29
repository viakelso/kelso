//go:build !unix

package cputime

import (
	"testing"
	"time"
)

// Now falls back to wall-clock time where the process's CPU time is not available.
func Now(testing.TB) time.Duration { return time.Duration(time.Now().UnixNano()) }
