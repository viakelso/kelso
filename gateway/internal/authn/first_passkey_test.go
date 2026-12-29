package authn_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// ADR-0027 §1: a sign-in at the provider never adds a passkey by itself, whatever the method and however fresh the
// sign-in: a person's first passkey takes a step-up, an enrol code or an approved kelso.passkey.enrol@1. (A session
// that could add one would turn a sign-in into a credential that confirms.)
func TestNoPasskeyFromASignInAlone(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	for _, m := range []core.ConfirmMethod{core.ConfirmPasskey, core.ConfirmPerPerson, core.ConfirmUpstream} {
		u.conf.Methods = map[core.WorkspaceID]core.ConfirmMethod{u.wsp: m}
		si, err := u.signIn("bob")
		if err != nil {
			t.Fatal(err)
		}
		p, err := u.auth(si.Cookie)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := u.svc.AddPasskeyOptions(u.ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := webauthntest.New(origin, rpID, webauthntest.ES256).Register(opts.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = u.svc.AddPasskey(u.ctx, p, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "laptop", Credential: resp}, core.StepUp{})
		code(t, err, problem.StepUpRequired)
	}
}
