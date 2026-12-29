package authn_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// The registration gate: without one a session registers another passkey; a gate that holds the enrolment answers
// core.HeldError before any challenge is issued.
func TestRegistrationGate(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	p, err := w.auth(made.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.AddPasskeyOptions(w.ctx, p); err != nil {
		t.Fatalf("no gate: %v", err)
	}
	cfg := w.config(true)
	cfg.RegistrationGate = fakes.RegistrationGate{Hold: &core.Approval{ID: "apr_enrol"}}
	gated, err := authn.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var h *core.HeldError
	if _, err := gated.AddPasskeyOptions(w.ctx, p); !errors.As(err, &h) || h.Approval.ID != "apr_enrol" {
		t.Fatalf("held: %v", err)
	}
	cfg.RegistrationGate = fakes.RegistrationGate{}
	open, _ := authn.New(cfg)
	if _, err := open.AddPasskeyOptions(w.ctx, p); err != nil {
		t.Fatalf("allowing gate: %v", err)
	}
}

// The gate is asked again as the registration finishes: its refusal there stores nothing, though the options were
// allowed.
func TestRegistrationGateAtFinish(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	p, err := w.auth(made.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	cfg := w.config(true)
	cfg.RegistrationGate = fakes.RegistrationGate{Refuse: kelso.New(problem.FloorPasskeyRequired, "")}
	gated, err := authn.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := gated.AddPasskeyOptions(w.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	phone := webauthntest.New(origin, rpID, webauthntest.Ed25519)
	resp, _ := phone.Register(opts.PublicKey)
	add := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "phone", Credential: resp}
	_, err = gated.AddPasskey(w.ctx, p, add, w.ownStepUp(p, addReq(add)))
	code(t, err, problem.FloorPasskeyRequired)
	if pks, err := w.svc.ListPasskeys(w.ctx, p); err != nil || len(pks) != 1 {
		t.Fatalf("stored on a refusal: %d %v", len(pks), err)
	}
}
