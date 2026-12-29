package brokerlocal_test

import (
	"regexp"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// The check code (28 Owner confirmations from the CLI) is XXX-XXX in base32, fixed for a challenge and different
// for another; the vector is shared with the web admin's implementation (web/apps/admin/src/lib/connstatement.ts).
func TestConfirmationCheckCode(t *testing.T) {
	ch := brokerlocal.ConfirmationChallenge([]byte("statement"))
	c := brokerlocal.ConfirmationCheckCode(ch)
	if !regexp.MustCompile(`^[A-Z2-7]{3}-[A-Z2-7]{3}$`).MatchString(c) {
		t.Fatalf("code %q", c)
	}
	if c != brokerlocal.ConfirmationCheckCode(ch) || c == brokerlocal.ConfirmationCheckCode(brokerlocal.ConfirmationChallenge([]byte("other"))) {
		t.Fatal("not a function of the challenge")
	}
	if got := brokerlocal.ConfirmationCheckCode(make([]byte, 32)); got != "NZS-G46" { // an independent computation (Python hashlib and base64)
		t.Fatalf("vector: %q", got)
	}
}
