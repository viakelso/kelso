package authn_test

import (
	"bytes"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
)

func TestStepUpHeaderRoundTrip(t *testing.T) {
	a := core.StepUpAssertion{ChallengeID: "cch_aaaaaaaaaaaaaaaaaaaaaaaaaa", CredentialID: []byte{1}, AuthenticatorData: []byte{2},
		ClientDataJSON: []byte("{}"), Signature: []byte{3}}
	got, err := authn.ParseStepUpHeader(authn.EncodeStepUpHeader(a))
	if err != nil || got.ChallengeID != a.ChallengeID || !bytes.Equal(got.Signature, a.Signature) || !bytes.Equal(got.ClientDataJSON, a.ClientDataJSON) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, h := range []string{"", "!!!", "e30", authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: "x"})} {
		_, err := authn.ParseStepUpHeader(h)
		code(t, err, problem.StepUpRequired)
	}
}

func FuzzParseStepUpHeader(f *testing.F) {
	f.Add(authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: "cch_aaaaaaaaaaaaaaaaaaaaaaaaaa", CredentialID: []byte{1},
		AuthenticatorData: []byte{2}, ClientDataJSON: []byte("{}"), Signature: []byte{3}}))
	f.Add("eyJ9")
	f.Fuzz(func(t *testing.T, h string) {
		a, err := authn.ParseStepUpHeader(h)
		if err == nil && (len(a.Signature) == 0 || len(a.ClientDataJSON) == 0 || a.ChallengeID == "") {
			t.Fatal("accepted an incomplete assertion")
		}
	})
}
