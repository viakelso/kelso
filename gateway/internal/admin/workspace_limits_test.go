package admin_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// The workspace's limits are shown with their defaults and use, the principals at four fifths of a per-principal
// limit or past it listed (the admin's highlight); an admin changes one, audited, and 0 puts it back to its default.
func TestWorkspaceLimitSettings(t *testing.T) {
	w := newWorld(t)
	// A client of the owner holds 17 subscriptions: four fifths of the default 20 is 16.
	w.q(func(q *store.Queries) error {
		for i := range 17 {
			if err := q.SubInsert(w.ctx, store.SubInsertParams{WorkspaceID: string(w.wsp), ID: fmt.Sprintf("sub_%02d", i),
				RootPrincipalID: string(w.owner), Client: "app_board", Content: "full", SystemTypes: []string{},
				TtlS: 3600, KeyWdek: []byte{1}, KeyKref: "k", Now: time.Now(), App: "app_board"}); err != nil {
				return err
			}
		}
		return nil
	})
	limits := func(s gen.WorkspaceSettings) map[string]gen.WorkspaceLimit {
		t.Helper()
		if s.Limits == nil || len(*s.Limits) != len(core.LimitSettingNames) {
			t.Fatalf("limits: %+v", s.Limits)
		}
		out := map[string]gen.WorkspaceLimit{}
		for _, l := range *s.Limits {
			out[string(l.Setting)] = l
		}
		return out
	}
	r, err := w.admin.GetWorkspaceSettings(w.as(), gen.GetWorkspaceSettingsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	ls := limits(gen.WorkspaceSettings(r.(gen.GetWorkspaceSettings200JSONResponse)))
	if l := ls[core.SettingWatchesPerPrincipal]; l.Value != 500 || l.Default != 500 || *l.Set || l.NearAt != 400 ||
		l.Used != 0 || l.Near == nil || len(*l.Near) != 0 {
		t.Fatalf("watches per principal: %+v", l)
	}
	if l := ls[core.SettingWatchesPerWorkspace]; l.Value != 5000 || l.Near != nil {
		t.Fatalf("watches per workspace: %+v", l)
	}
	l := ls[core.SettingSubscriptionsPerPrincipal]
	if l.Value != 20 || l.NearAt != 16 || l.Used != 17 || l.Near == nil || len(*l.Near) != 1 ||
		(*l.Near)[0].Principal != string(w.owner) || (*l.Near)[0].Client == nil || *(*l.Near)[0].Client != "app_board" ||
		(*l.Near)[0].Count != 17 {
		t.Fatalf("subscriptions per principal: %+v", l)
	}
	if l := ls[core.SettingSubscriptionsPerWorkspace]; l.Used != 17 || l.Value != 500 {
		t.Fatalf("subscriptions per workspace: %+v", l)
	}

	update := func(u gen.WorkspaceLimitsUpdate) (map[string]gen.WorkspaceLimit, error) {
		r, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{
			Body: &gen.WorkspaceSettingsUpdate{Limits: &u}})
		if err != nil {
			return nil, err
		}
		return limits(gen.WorkspaceSettings(r.(gen.UpdateWorkspaceSettings200JSONResponse))), nil
	}
	n := len(w.events())
	ls, err = update(gen.WorkspaceLimitsUpdate{SubscriptionsPerPrincipal: ptr(40)})
	if err != nil {
		t.Fatal(err)
	}
	if l := ls[core.SettingSubscriptionsPerPrincipal]; l.Value != 40 || l.Default != 20 || !*l.Set || len(*l.Near) != 0 {
		t.Fatalf("raised: %+v", l)
	}
	entries := w.audit.Entries()
	if len(entries) != n+1 || entries[n].Event != "workspace.settings_changed" ||
		entries[n].Fields["setting"] != core.SettingSubscriptionsPerPrincipal || entries[n].Fields["from"] != 20 ||
		entries[n].Fields["to"] != 40 {
		t.Fatalf("audit: %+v", entries[n:])
	}
	if _, err := update(gen.WorkspaceLimitsUpdate{SubscriptionsPerPrincipal: ptr(40)}); err != nil || len(w.events()) != n+1 {
		t.Fatalf("an unchanged limit: %v %v", err, w.events()[n:])
	}
	ls, err = update(gen.WorkspaceLimitsUpdate{SubscriptionsPerPrincipal: ptr(0)})
	if l := ls[core.SettingSubscriptionsPerPrincipal]; err != nil || l.Value != 20 || *l.Set {
		t.Fatalf("back to the default: %+v %v", l, err)
	}
	for _, bad := range []int{-1, core.MaxLimitSetting + 1} {
		if _, err := update(gen.WorkspaceLimitsUpdate{WatchesPerPrincipal: ptr(bad)}); kelso.CodeOf(err) != problem.InvalidInput {
			t.Fatalf("%d: %v", bad, err)
		}
	}
}

// Who holds how many watches and subscriptions is a workspace admin's to see. The settings are readable with
// admin:personal_connections, a member's scope: a member sees the limits and the workspace's counts, but the
// per-principal use of their own chain root alone, never another principal's id, client or count.
func TestWorkspaceLimitsMemberSeesOnlyOwnUse(t *testing.T) {
	w := newWorld(t)
	member := core.PrincipalID(ids.New(ids.PrefixUser))
	w.q(func(q *store.Queries) error {
		if _, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(member),
			Handle: "mia"}); err != nil {
			return err
		}
		for i := range 18 { // past four fifths of 20
			if err := q.SubInsert(w.ctx, store.SubInsertParams{WorkspaceID: string(w.wsp), ID: fmt.Sprintf("sub_o%02d", i),
				RootPrincipalID: string(w.owner), Client: "app_board", Content: "full", SystemTypes: []string{},
				TtlS: 3600, KeyWdek: []byte{1}, KeyKref: "k", Now: time.Now(), App: "app_board"}); err != nil {
				return err
			}
		}
		for i := range 2 { // the member's own
			if err := q.SubInsert(w.ctx, store.SubInsertParams{WorkspaceID: string(w.wsp), ID: fmt.Sprintf("sub_m%02d", i),
				RootPrincipalID: string(member), Client: "cli", Content: "full", SystemTypes: []string{},
				TtlS: 3600, KeyWdek: []byte{1}, KeyKref: "k", Now: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	})
	settings := func(ctx context.Context) map[string]gen.WorkspaceLimit {
		t.Helper()
		r, err := w.admin.GetWorkspaceSettings(ctx, gen.GetWorkspaceSettingsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]gen.WorkspaceLimit{}
		for _, l := range *gen.WorkspaceSettings(r.(gen.GetWorkspaceSettings200JSONResponse)).Limits {
			out[string(l.Setting)] = l
		}
		return out
	}
	memberCtx := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: member, Kind: ids.KindUser,
		Roles: []string{"member"}, Scopes: roleScopes("member"), Chain: core.Chain{IDs: []core.PrincipalID{member}}})
	ls := settings(memberCtx)
	if l := ls[core.SettingSubscriptionsPerPrincipal]; l.Value != 20 || l.Used != 2 || l.Near == nil || len(*l.Near) != 0 {
		t.Fatalf("a member's view of the per-principal limit: %+v", l)
	}
	if l := ls[core.SettingSubscriptionsPerWorkspace]; l.Used != 20 {
		t.Fatalf("a member's view of the workspace's limit: %+v", l)
	}
	// The owner sees the user near the limit.
	if l := settings(w.as())[core.SettingSubscriptionsPerPrincipal]; l.Used != 18 || l.Near == nil || len(*l.Near) != 1 ||
		(*l.Near)[0].Principal != string(w.owner) {
		t.Fatalf("the owner's view: %+v", l)
	}
	// A member can't change a limit.
	_, err := w.admin.UpdateWorkspaceSettings(memberCtx, gen.UpdateWorkspaceSettingsRequestObject{
		Body: &gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{WatchesPerPrincipal: ptr(1000)}}})
	if kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("a member raised a limit: %v", err)
	}
}
