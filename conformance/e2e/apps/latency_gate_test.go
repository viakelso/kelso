package apps

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// The milestone gate. Every known defect that keeps a test of this package from running is one entry of the registry
// (knownDefects, harness_defects_test.go), and its tests skip through skipDefect while it is listed. That keeps
// make check green while a fix is pending, but a milestone must not be tagged on skips: with KELSO_E2E_GATE=1 (make
// e2e-latency and make milestone-gate) TestOpenDefects fails while the registry lists anything.

// gateEnv turns the milestone gate on.
const gateEnv = "KELSO_E2E_GATE"

// TestOpenDefects fails the milestone gate while a known defect is listed: each one is a test that skips.
func TestOpenDefects(t *testing.T) {
	if os.Getenv(gateEnv) != "1" {
		t.Skipf("the milestone gate runs with %s=1 (make milestone-gate, make e2e-latency)", gateEnv)
	}
	if len(knownDefects) == 0 {
		return
	}
	names := make([]string, 0, len(knownDefects))
	for n := range knownDefects {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString("\n  " + n + ": " + knownDefects[n])
	}
	t.Errorf("%d known defects still skip tests of this package; a milestone can't be tagged until each is fixed and "+
		"its entry removed:%s", len(names), b.String())
}
