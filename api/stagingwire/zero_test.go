package stagingwire_test

import (
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/pkg/grant"
)

// Unknown-number cleanup has the same immutable binding as begin, and no callback or sealed-input authority.
func TestUnknownNumberDropKeepsItsBinding(t *testing.T) {
	a := &brokerv1.CredentialAction{Op: grant.OpStagingDrop, Slot: "default", Staging: &brokerv1.StagingReference{Session: "cse_test", Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Slot: "default"}, StagingBegin: &brokerv1.StagingBegin{Owner: "usr_test"}}
	hash, err := stagingwire.Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	g := grant.Grant{Con: a.Staging.Connection, Chain: grant.Chain{Root: a.StagingBegin.Owner}, Act: grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: "default", StagingHash: hash}}
	if _, err := stagingwire.Match(g, a); err != nil {
		t.Fatal(err)
	}
	a.StagingBegin.Owner = "usr_other"
	if _, err := stagingwire.Match(g, a); !errors.Is(err, stagingwire.ErrBindingMismatch) {
		t.Fatal("unknown-number drop ignored owner")
	}
	a.StagingBegin.Owner = "usr_test"
	a.OauthCode = "code"
	if _, err := stagingwire.Fields(a); !errors.Is(err, stagingwire.ErrInvalid) {
		t.Fatal("drop accepted callback authority")
	}
	a.OauthCode = ""
	a.StagingInput = &brokerv1.StagingInput{TryId: "try"}
	if _, err := stagingwire.Fields(a); !errors.Is(err, stagingwire.ErrInvalid) {
		t.Fatal("drop accepted preparation authority")
	}
	a.StagingInput = nil
	for _, op := range []string{grant.OpStagingStage, grant.OpStagingActivate} {
		a.Op = op
		if op == grant.OpStagingStage {
			a.OauthState, a.OauthCode = "state", "code"
		} else {
			a.OauthState, a.OauthCode = "", ""
		}
		if _, err := stagingwire.Fields(a); !errors.Is(err, stagingwire.ErrInvalid) {
			t.Fatal("zero number admitted for", op)
		}
	}
}
