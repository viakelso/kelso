package fakes

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/evidence"
)

func code(err error) problem.Code {
	var k *kelso.Error
	if errors.As(err, &k) {
		return k.Code
	}
	return ""
}

func TestConfirmerSpendOnce(t *testing.T) {
	ctx := context.Background()
	f := &Confirmer{}
	p := core.Principal{Workspace: "wsp_a", ID: "usr_a"}
	c, err := f.Create(ctx, p, core.ConfirmStepUp, "ref", []byte("h"), time.Time{})
	if err != nil || c.Method != core.ConfirmPasskey || c.Options == nil {
		t.Fatalf("create: %+v %v", c, err)
	}
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmStepUp, []byte("h")); code(err) != problem.StepUpRequired {
		t.Fatalf("spend unconfirmed: %v", err)
	}
	f.Confirm(c.ID, core.ConfirmEvidence{Kind: evidence.KindWebAuthn, User: "usr_a"})
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmStepUp, []byte("other")); code(err) != problem.StepUpRequired {
		t.Fatalf("spend other bound: %v", err)
	}
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmApproval, []byte("h")); code(err) != problem.StepUpRequired {
		t.Fatalf("spend other purpose: %v", err)
	}
	if ev, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmStepUp, []byte("h")); err != nil || len(ev) != 1 {
		t.Fatalf("spend: %v %v", ev, err)
	}
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmStepUp, []byte("h")); code(err) != problem.ConfirmationStale {
		t.Fatalf("second spend: %v", err)
	}
}

func TestConfirmerMethodSwitchAndFloor(t *testing.T) {
	ctx := context.Background()
	f := &Confirmer{Methods: map[core.WorkspaceID]core.ConfirmMethod{}, Floor: map[string]bool{"floor": true}}
	p := core.Principal{Workspace: "wsp_a"}
	c, _ := f.Create(ctx, p, core.ConfirmApproval, "x", nil, time.Time{})
	f.Confirm(c.ID, core.ConfirmEvidence{Kind: evidence.KindWebAuthn})
	f.Methods["wsp_a"] = core.ConfirmUpstream
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmApproval, nil); code(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("after switch: %v", err)
	}
	c, _ = f.Create(ctx, p, core.ConfirmApproval, "floor", nil, time.Time{})
	if c.Begin == nil || c.Begin.Challenge != c.ID {
		t.Fatalf("upstream challenge without begin: %+v", c)
	}
	f.Confirm(c.ID, core.ConfirmEvidence{Kind: evidence.KindUpstream})
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmApproval, nil); code(err) != problem.FloorPasskeyRequired {
		t.Fatalf("floor with one kind: %v", err)
	}
	f.Confirm(c.ID, core.ConfirmEvidence{Kind: evidence.KindWebAuthn})
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmApproval, nil); err != nil {
		t.Fatalf("floor with both: %v", err)
	}
}

func TestConfirmerExpiry(t *testing.T) {
	ctx := context.Background()
	clk := NewClock(time.Unix(1000, 0))
	f := &Confirmer{Clock: clk, TTL: time.Minute}
	p := core.Principal{Workspace: "wsp_a"}
	c, _ := f.Create(ctx, p, core.ConfirmStepUp, "r", nil, time.Time{})
	f.Confirm(c.ID, core.ConfirmEvidence{Kind: evidence.KindWebAuthn})
	clk.Advance(time.Minute)
	if _, err := f.Spend(ctx, nil, p, c.ID, core.ConfirmStepUp, nil); code(err) != problem.ConfirmationStale {
		t.Fatalf("expired: %v", err)
	}
}

func TestPasskeyDirectoryProvenance(t *testing.T) {
	ctx := context.Background()
	d := &PasskeyDirectory{}
	d.Add(core.PasskeyRecord{Account: "acc_a", Provenance: core.ProvenanceAccount, CredentialID: []byte("ca")})
	d.Add(core.PasskeyRecord{Account: "acc_a", Provenance: core.ProvenanceIdP, IdPWorkspace: "wsp_1", CredentialID: []byte("ci")})
	d.Join("acc_a", "wsp_1", "usr_1")
	d.Join("acc_a", "wsp_2", "usr_2")
	if r, err := d.Credential(ctx, "wsp_2", []byte("ca")); err != nil || r.User != "usr_2" {
		t.Fatalf("account passkey in wsp_2: %+v %v", r, err)
	}
	if _, err := d.Credential(ctx, "wsp_2", []byte("ci")); code(err) != problem.NotFound {
		t.Fatalf("idp passkey outside its workspace: %v", err)
	}
	if rs, _ := d.ForUser(ctx, "wsp_1", "usr_1"); len(rs) != 2 {
		t.Fatalf("wsp_1 sees %d", len(rs))
	}
	d.Leave("acc_a", "wsp_2")
	if _, err := d.Credential(ctx, "wsp_2", []byte("ca")); code(err) != problem.NotFound {
		t.Fatalf("after leaving: %v", err)
	}
}

func TestPersonalConnectionResolvesToOwner(t *testing.T) {
	ctx := context.Background()
	m := &Membership{Owners: map[core.ConnectionID]core.UserID{"con_p": "usr_o"}}
	r := &ApproverResolver{Membership: m, RoleUsers: map[string][]core.UserID{"admin": {"usr_x"}}}
	got, _ := r.Resolve(ctx, "wsp_a", "con_p", core.ApproverSpec{Roles: []string{"admin"}})
	if len(got) != 1 || got[0] != "usr_o" {
		t.Fatalf("personal: %v", got)
	}
	got, _ = r.Resolve(ctx, "wsp_a", "con_s", core.ApproverSpec{Roles: []string{"admin"}, Users: []core.UserID{"usr_x"}})
	if len(got) != 1 || got[0] != "usr_x" {
		t.Fatalf("shared: %v", got)
	}
	admin := core.Principal{ID: "usr_x", Chain: core.Chain{IDs: []core.PrincipalID{"usr_x"}}}
	if ok, _ := m.Visible(ctx, admin, "con_p"); ok {
		t.Fatal("admin sees a personal connection")
	}
}

func TestUpstreamStateOnce(t *testing.T) {
	ctx := context.Background()
	u := &Upstream{}
	r, _ := u.Begin(ctx, core.UpstreamBegin{Workspace: "wsp_a", Purpose: core.UpstreamSignIn})
	if r.SetBinder == "" {
		t.Fatal("no binder set")
	}
	pu, _ := url.Parse(r.URL)
	q := map[string]string{"state": pu.Query().Get("state")}
	u.SignIn(core.UpstreamClaims{Subject: "s"})
	if _, err := u.Complete(ctx, q, "other"); code(err) != problem.UpstreamAuthFailed {
		t.Fatalf("other binder: %v", err)
	}
	r, _ = u.Begin(ctx, core.UpstreamBegin{Binder: "b"})
	if r.SetBinder != "" {
		t.Fatal("binder replaced")
	}
	pu, _ = url.Parse(r.URL)
	q = map[string]string{"state": pu.Query().Get("state")}
	if c, err := u.Complete(ctx, q, "b"); err != nil || c.Subject != "s" {
		t.Fatalf("complete: %+v %v", c, err)
	}
	if _, err := u.Complete(ctx, q, "b"); code(err) != problem.UpstreamAuthFailed {
		t.Fatalf("replayed state: %v", err)
	}
}
