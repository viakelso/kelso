package tunnelhub_test

import (
	"testing"

	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// kelso-browserd tells a withdrawn host from one gone for good by these texts alone, as the fake gateway gives them: a
// changed text would leave the worker silent about why it gets no work.
func TestTheHostRefusalsAreTheWorkersTexts(t *testing.T) {
	if tunnelhub.HostWithdrawnMessage != browserhost.Withdrawn || tunnelhub.HostGoneMessage != browserhost.Gone {
		t.Errorf("the gateway says %q and %q, the worker looks for %q and %q", tunnelhub.HostWithdrawnMessage,
			tunnelhub.HostGoneMessage, browserhost.Withdrawn, browserhost.Gone)
	}
}
