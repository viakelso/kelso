package authn_test

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The approver set is the owners' passkeys for the workspace's relying party; a confirmation signed by one through the
// request options verifies the way the broker checks it (26 Owner-confirmed connections).
func TestApproversAndConfirmationOptions(t *testing.T) {
	w := newWorld(t)
	set, err := w.svc.Approvers(w.ctx, w.wsp)
	if err != nil || len(set.Approvers) != 0 || set.RPID != "" {
		t.Fatalf("before enrolment: %+v %v", set, err)
	}
	w.mustEnrol()
	set, err = w.svc.Approvers(w.ctx, w.wsp)
	if err != nil || len(set.Approvers) != 1 || set.RPID != rpID || set.Origin != origin ||
		set.Approvers[0].User != string(w.owner) || set.Approvers[0].Name != "mac" {
		t.Fatalf("after enrolment: %+v %v", set, err)
	}

	st, err := brokerlocal.MarshalStatement(brokerlocal.ConnectionStatement{V: 1, Wsp: string(w.wsp), Brk: "brk_1",
		Rec: []byte{0xa0}, Label: "jira", Iat: uint64(w.clock.Now().Unix()), Exp: uint64(w.clock.Now().Add(5 * time.Minute).Unix())})
	if err != nil {
		t.Fatal(err)
	}
	opts, err := w.svc.ConfirmationOptions(w.ctx, brokerlocal.ConfirmationChallenge(st), [][]byte{set.Approvers[0].Cred}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		UserVerification string `json:"userVerification"`
		AllowCredentials []any  `json:"allowCredentials"`
	}
	if json.Unmarshal(opts, &o) != nil || o.UserVerification != "required" || len(o.AllowCredentials) != 1 {
		t.Fatalf("options %s", opts)
	}
	resp, err := w.key.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	as, err := webauthn.ParseAssertion(resp)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := brokerlocal.MarshalEvidence(brokerlocal.ConnectionEvidence{Cred: as.CredentialID, AD: as.AuthenticatorData,
		CDJ: as.ClientDataJSON, Sig: as.Signature})
	if err != nil {
		t.Fatal(err)
	}
	if _, ap, err := brokerlocal.VerifyConfirmation(st, ev, brokerlocal.Expect{Workspace: string(w.wsp), Broker: "brk_1",
		Object: []byte{0xa0}, Now: w.clock.Now()}, set); err != nil || ap.User != string(w.owner) {
		t.Fatalf("verify: %v", err)
	}
}
