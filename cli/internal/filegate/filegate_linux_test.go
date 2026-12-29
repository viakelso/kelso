package filegate

import (
	"os"
	"path/filepath"
	"testing"
)

// /proc and /sys files look regular; they are refused even with a terminal and when the working directory is /proc
// (another process's environment, this one's open files).
func TestProcAndSysAreRefused(t *testing.T) {
	l := newLayout(t)
	for _, p := range []string{"/proc/self/environ", "/proc/self/status", "/sys/kernel/hostname"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		for _, g := range []Gate{l.gate(l.work, true), l.gate("/proc", false)} {
			if r := refusal(t, nonNil(g.ReadFile(p))); r != ReasonNotRegular {
				t.Fatalf("%s: %s", p, r)
			}
		}
	}
	// A symlink in the working directory to a /proc file is the same file.
	sym := filepath.Join(l.work, "env")
	if err := os.Symlink("/proc/self/environ", sym); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, nonNil(l.gate(l.work, false).ReadFile(sym))); r != ReasonNotRegular {
		t.Fatalf("symlink to /proc: %s", r)
	}
}
