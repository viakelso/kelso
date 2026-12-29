package audit_test

import (
	"bytes"
	"context"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// The method is exclusive (ADR-0027 §1): a decision confirmed in the method the workspace wasn't in is refused
// offline, as the gateway refuses it (confirmation_method_mismatch).
func TestVerifyApprovalExportMethodMismatch(t *testing.T) {
	t.Run("upstream evidence in passkey mode", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		audittest.ConfirmationsChanged(f.l, audit.MethodPasskey, "off")
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		wantReason(t, f, evidence.ReasonMethod)
	})
	t.Run("passkey evidence in upstream mode", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		w := f.pk.AssertEvidence(t, f.st, alice)
		f.decide(audittest.EncodeSet(t, evidence.DecisionEvidence{{WebAuthn: &w}}), audittest.UpstreamDecision{})
		wantReason(t, f, evidence.ReasonMethod)
	})
	t.Run("both evidences in passkey mode", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		audittest.ConfirmationsChanged(f.l, audit.MethodPasskey, "off")
		u := audittest.UpstreamEvidence(f.st, alice, upCID, aSub, f.token(audittest.Claims{}))
		w := f.pk.AssertEvidence(t, f.st, alice)
		f.decide(audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}, {WebAuthn: &w}}),
			audittest.UpstreamDecision{Cred: f.pk.CredID()})
		wantReason(t, f, evidence.ReasonMethod)
	})
	t.Run("upstream evidence with no method recorded", func(t *testing.T) {
		// Without a settings.confirmations_changed entry the workspace is in passkey mode.
		l := audittest.New(t)
		p := audittest.NewProvider(t, "k1")
		audittest.IdPChanged(l, audittest.ClientID)
		audittest.Link(l, alice, aSub)
		p.KeySeen(t, l)
		now := l.Clock()
		st := audittest.UpstreamStatement(t, l.Workspace, upApr, now)
		f := &upstreamFixture{l: l, p: p, st: st, created: now.Add(1e9), auth: now.Add(2e9)}
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
		wantReason(t, f, evidence.ReasonMethod)
	})
}

// A new issuer removes every link (ADR-0027 §4): a link made under an issuer the provider left no longer confirms,
// even after the provider returns to that issuer.
func TestVerifyApprovalExportIssuerChangeRemovesLinks(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	f.l.Append(map[string]any{"kind": tlog.KindAdmin, "event": "settings.idp_changed", "idp": audittest.IdP,
		"iss": "https://other-idp.test", "client_id": audittest.ClientID})
	audittest.IdPChanged(f.l, audittest.ClientID)
	f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{})
	wantReason(t, f, evidence.ReasonLinkUnknown)

	// Linking again under the returned issuer confirms.
	g := newUpstreamFixture(t, fixtureOpts{})
	g.l.Append(map[string]any{"kind": tlog.KindAdmin, "event": "settings.idp_changed", "idp": audittest.IdP,
		"iss": "https://other-idp.test", "client_id": audittest.ClientID})
	audittest.IdPChanged(g.l, audittest.ClientID)
	audittest.Link(g.l, alice, aSub)
	g.decide(g.upstreamOnly(t, g.token(audittest.Claims{})), audittest.UpstreamDecision{})
	var buf bytes.Buffer
	g.l.AppendN(1)
	g.l.Checkpoint()
	g.l.Export(&buf, 1)
	if res, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, g.l), &config.AuditState{}, upApr,
		audit.ExportOptions{}); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
}
