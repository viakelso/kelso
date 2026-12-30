//go:build !race

// This test measures CPU time. The race detector multiplies it and finds nothing in its single goroutine, so
// `make test`, which uses it, leaves the test out and `make test-timing` runs it.

package detectors

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/screen/internal/cputime"
)

// TestSecretsLinearTime feeds hostile 1 MiB bodies and asserts a per-KB bound on the CPU time they take. CPU time
// does not grow on a loaded host; the bound is far below the quadratic behaviour it guards against.
func TestSecretsLinearTime(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const size = 1 << 20
	for name, unit := range map[string]string{
		"api_key":  "api_key=",
		"token":    "token ",
		"password": "password: ",
		"auth":     "authauthauth",
		"secret":   "secret_key " + fill(alnum, 40, "s") + " ",
		"urls":     "https://a.example/login?code=12345&token=",
	} {
		body := strings.Repeat(unit, size/len(unit))
		start := cputime.Now(t)
		Secrets(body)
		Detect(body, nil)
		if d := cputime.Since(t, start); d > 4*time.Second {
			t.Errorf("%s: %v of CPU for 1 MiB (%.1f ms/KB)", name, d, float64(d.Milliseconds())/1024)
		}
	}
}
