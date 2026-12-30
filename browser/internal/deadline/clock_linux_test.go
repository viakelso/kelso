package deadline

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The kernel's uptime counts the time the machine slept.
func TestNowIsTheUptime(t *testing.T) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Fatal(err)
	}
	s, err := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	if d := Now() - time.Duration(s*float64(time.Second)); d < -time.Second || d > 10*time.Second {
		t.Errorf("the clock is %v off the uptime", d)
	}
}
