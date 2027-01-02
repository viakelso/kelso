package e2e

import (
	"bytes"
	"os"
	"testing"
)

// TestReleaseBinariesHaveNoE2EHooks checks that the gateway and the broker as built by default (and so by the
// release build, which sets no build tags) contain neither their end-to-end hook's variables nor its warning: only
// the kelso_e2e build tag compiles them in. The builds with the tag, which the tests run, do contain them.
func TestReleaseBinariesHaveNoE2EHooks(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binaries")
	}
	for _, c := range []struct {
		bin     string
		markers []string
		want    bool
	}{
		{bins.gatewayDefault, gatewayHook, false},
		{bins.gateway, gatewayHook, true},
		{bins.brokerDefault, brokerHook, false},
		{bins.broker, brokerHook, true},
	} {
		b, err := os.ReadFile(c.bin)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range c.markers {
			if got := bytes.Contains(b, []byte(s)); got != c.want {
				t.Errorf("%s contains %q: %v, want %v", c.bin, s, got, c.want)
			}
		}
	}
}

// The strings that only a binary with its end-to-end hook contains.
var (
	gatewayHook = []string{"KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL", "KELSO_E2E_BROKER_CERT_LIFE", "KELSO_E2E_DELETION_INTERVAL", "KELSO_E2E_PROVIDER_RULES_FROM", "end-to-end test build"}
	brokerHook  = []string{"KELSO_E2E_SERVICES", "KELSO_E2E_PROVIDER_RULES_FROM", "end-to-end test build", "e2e.oauth.complete"}
)
