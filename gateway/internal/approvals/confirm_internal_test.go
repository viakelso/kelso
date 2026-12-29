package approvals

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/evidence"
)

// The default evidence verifier refuses, before any passkey is looked up, what the passkey path can't verify: an empty
// set, a challenge that isn't the statement's, an item with no or both kinds, evidence over another statement, and any
// upstream evidence.
func TestPasskeyVerifierRefusesUnverifiableSets(t *testing.T) {
	v := passkeyVerifier{s: &Service{}}
	p := core.Principal{Workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", ID: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	st := []byte("statement")
	ch := evidence.Challenge(st)
	up := &evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream, ST: st}
	wa := &evidence.Evidence{ST: []byte("another statement")}
	for _, c := range []struct {
		name      string
		challenge []byte
		set       evidence.DecisionEvidence
		want      problem.Code
	}{
		{"empty", ch, nil, problem.Unauthenticated},
		{"another challenge", evidence.Challenge([]byte("x")), evidence.DecisionEvidence{{Upstream: up}}, problem.Unauthenticated},
		{"no kind", ch, evidence.DecisionEvidence{{}}, problem.Unauthenticated},
		{"both kinds", ch, evidence.DecisionEvidence{{WebAuthn: wa, Upstream: up}}, problem.Unauthenticated},
		{"another statement", ch, evidence.DecisionEvidence{{WebAuthn: wa}}, problem.Unauthenticated},
		{"upstream", ch, evidence.DecisionEvidence{{Upstream: up}}, problem.ConfirmationMethodMismatch},
	} {
		if _, err := v.Verify(context.Background(), p, st, c.challenge, c.set); kelso.CodeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
}
