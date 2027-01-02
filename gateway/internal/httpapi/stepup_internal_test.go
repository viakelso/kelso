package httpapi

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	teamfix "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/team"
)

// An elevated request (an item of a confirmed change set, setup mode) has its step-up already, and is never marked
// stepped-up (core.WithStepUp): a change that asks for a fresh step-up of its own is refused there.
func TestElevatedRequestNotSteppedUp(t *testing.T) {
	s := &Server{}
	p := core.Principal{Workspace: "wsp_x", ID: "usr_x", Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{"usr_x"}}}
	ctx := withElevated(context.Background(), p)
	header := "anything"
	for _, h := range []*string{nil, &header} {
		got, err := s.steppedUp(ctx, p, h)
		if err != nil {
			t.Fatalf("elevated: %v", err)
		}
		if core.SteppedUp(got) {
			t.Fatal("an elevated request was marked stepped-up")
		}
	}
}

// The team service's own check (team.ownerStepUp) refuses a change to an owner's role that reaches it without a
// fresh step-up, whatever the route did: here an elevated request, which the route lets through unmarked.
func TestOwnerStepUpInTheService(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Acme", Slug: "default", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := team.New(team.Config{Store: st, Identity: idn, Audit: &fakes.AuditLog{}, Origin: "https://gw.test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	fx := teamfix.New(t, db)
	olga := fx.Member(string(res.WorkspaceID), fx.Account("Olga"), "olga", "owner")
	s := &Server{cfg: Config{Team: svc}}
	fx.Exec(`INSERT INTO agents (workspace_id, id, parent_id, name, jkt, responsible) VALUES ($1, $2, $1, 'nightly', 'nightly', $3)`, string(res.WorkspaceID),
		ids.New(ids.PrefixAgent), olga)
	p := core.Principal{Workspace: res.WorkspaceID, ID: core.PrincipalID(res.OwnerID), Kind: ids.KindUser, Level: core.LevelStandard,
		Scopes: []string{core.ScopeAdminUsers}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(res.OwnerID)}}}
	req := gen.RevokeUserRoleRequestObject{User: olga, Role: store.RoleOwner}
	ctx = core.WithPrincipal(ctx, p)
	// What the removal would do names the agents of the workspace that ask for her.
	if r, err := s.GetUserLeaving(ctx, gen.GetUserLeavingRequestObject{User: olga}); err != nil {
		t.Fatal(err)
	} else if l, ok := r.(gen.GetUserLeaving200JSONResponse); !ok || l.AskedAbout == nil || len(*l.AskedAbout) != 1 || (*l.AskedAbout)[0].Name != "nightly" {
		t.Errorf("leaving: %+v", r)
	}
	_, err = s.RevokeUserRole(withElevated(ctx, p), req)
	if kelso.CodeOf(err) != problem.StepUpRequired {
		t.Fatalf("an owner's demotion without a fresh step-up: %v", err)
	}
	if _, err := s.RevokeUserRole(withElevated(core.WithStepUp(ctx), p), req); err != nil {
		t.Fatalf("with one: %v", err)
	}
}
