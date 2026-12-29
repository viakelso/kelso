package conformance

import (
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// The fakes mark their signed URLs with fakes.SignedCanary and FindSignedURL greps for signedURLCanary:
// two copies of one marker, kept equal here so a rename on either side cannot blind the check.
func TestSignedURLCanaryMatchesFakes(t *testing.T) {
	if signedURLCanary != fakes.SignedCanary {
		t.Fatalf("signedURLCanary %q != fakes.SignedCanary %q", signedURLCanary, fakes.SignedCanary)
	}
}
