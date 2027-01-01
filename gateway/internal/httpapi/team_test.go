package httpapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	teamfix "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/team"
)

// inviteWays stands in for authn's invite ways (httpapi.InviteWays): the passkey ceremonies are authn's tests; here
// an accept joins acc (when set; else the one refusal) and a registration creates a new account, through the real
// team service, and each answers a session.
type inviteWays struct {
	svc *team.Service
	wsp core.WorkspaceID
	acc core.AccountID
	got []core.WebAuthnResponse
}

func (w *inviteWays) signedIn(u core.TeamUser) core.SignedIn {
	return core.SignedIn{Principal: core.Principal{Workspace: w.wsp, ID: core.PrincipalID(u.ID), Kind: ids.KindUser,
		Roles: u.Roles, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u.ID)}}}, Cookie: "invite-session"}
}

func (w *inviteWays) InviteAccept(ctx context.Context, token string, resp core.WebAuthnResponse, _ core.ClientInfo) (core.SignedIn, error) {
	w.got = append(w.got, resp)
	if w.acc == "" {
		return core.SignedIn{}, kelso.New(problem.Unauthenticated, "")
	}
	u, err := w.svc.JoinWithAccount(ctx, w.wsp, token, w.acc)
	return w.signedIn(u), err
}

func (w *inviteWays) InviteRegisterOptions(ctx context.Context, token, name string, _ core.ClientInfo) (core.WebAuthnOptions, error) {
	if _, _, err := w.svc.InviteOpen(ctx, w.wsp, token); err != nil {
		return core.WebAuthnOptions{}, err
	}
	return core.WebAuthnOptions{ChallengeID: "wch_x", PublicKey: json.RawMessage(`{"challenge":"x","user":{"name":"` + name + `"}}`)}, nil
}

func (w *inviteWays) InviteRegister(ctx context.Context, token string, resp core.WebAuthnResponse, _ core.ClientInfo) (core.SignedIn, error) {
	w.got = append(w.got, resp)
	u, err := w.svc.JoinAsNewAccount(ctx, w.wsp, token, core.AccountID(ids.New(ids.PrefixAccount)), "New")
	return w.signedIn(u), err
}

// teamWorld is a world whose team routes run on a real team service over a migrated schema.
type teamWorld struct {
	*world
	db     *testkit.DB
	fix    *teamfix.T
	dbWsp  core.WorkspaceID
	owner  core.UserID
	logs   *syncBuf
	taudit *fakes.AuditLog
	ways   *inviteWays
}

func newTeamWorld(t *testing.T, opts ...func(*httpapi.Config)) *teamWorld {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Acme", Slug: "default", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	tw := &teamWorld{db: db, fix: teamfix.New(t, db), dbWsp: res.WorkspaceID, owner: res.OwnerID, logs: &syncBuf{},
		taudit: &fakes.AuditLog{}}
	svc, err := team.New(team.Config{Store: st, Identity: idn, Audit: tw.taudit, Origin: "https://gw.test",
		Log: slog.New(slog.NewTextHandler(tw.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	tw.ways = &inviteWays{svc: svc, wsp: res.WorkspaceID}
	tw.world = newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Team, c.Invites = res.WorkspaceID, svc, tw.ways
		c.Audit = tw.taudit // the team's entries, as owners read them
		c.Log = slog.New(slog.NewTextHandler(tw.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		for _, o := range opts {
			o(c)
		}
	})
	return tw
}

// Without the invite ways wired, accepting answers internal and leaves the invite open.
func TestAcceptInviteNeedsTheWays(t *testing.T) {
	tw := newTeamWorld(t, func(c *httpapi.Config) { c.Invites = nil })
	owner := tw.user(tw.owner, core.ScopeAdminUsers)
	r := tw.send(owner, http.MethodPost, "/v1/admin/invites", map[string]any{"role": "member"}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusCreated {
		t.Fatalf("invite: %d %s", r.code, r.body)
	}
	var inv struct{ Token string }
	r.json(&inv)
	r = tw.do(http.MethodPost, "/v1/invites/accept", acceptBody(inv.Token), client, "web")
	if r.code != http.StatusInternalServerError {
		t.Fatalf("accept: %d %s", r.code, r.body)
	}
	if r := tw.do(http.MethodPost, "/v1/invites/lookup", map[string]any{"token": inv.Token}, client, "web"); r.code != http.StatusOK {
		t.Fatalf("the invite after the refused accept: %d %s", r.code, r.body)
	}
}

func acceptBody(token string) map[string]any {
	return map[string]any{"token": token, "challenge_id": "wch_x", "credential": map[string]any{"id": "x"}}
}

func (tw *teamWorld) user(u core.UserID, scopes ...string) core.Principal {
	return core.Principal{Workspace: tw.dbWsp, ID: core.PrincipalID(u), Kind: ids.KindUser, Level: core.LevelStandard,
		Scopes: scopes, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u)}}}
}

func TestTeamRoutesInvite(t *testing.T) {
	tw := newTeamWorld(t)
	owner := tw.user(tw.owner, core.ScopeAdminUsers)
	if r := tw.send(owner, http.MethodPost, "/v1/admin/invites", map[string]any{"role": "member"}); r.problem()["code"] != "step_up_required" {
		t.Fatalf("invite without a step-up: %d %s", r.code, r.body)
	}
	// A lifetime past the workspace's invite lifetime, or one that would overflow, is refused.
	for _, ttl := range []int64{30 * 24 * 3600, 1 << 62} {
		if r := tw.send(owner, http.MethodPost, "/v1/admin/invites", map[string]any{"role": "member", "ttl": ttl},
			"Kelso-Step-Up", stepUpHeader()); r.problem()["code"] != "invalid_input" {
			t.Fatalf("ttl %d: %d %s", ttl, r.code, r.body)
		}
	}
	r := tw.send(owner, http.MethodPost, "/v1/admin/invites", map[string]any{"role": "member"}, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusCreated {
		t.Fatalf("invite: %d %s", r.code, r.body)
	}
	var inv struct{ ID, Token, URL string }
	r.json(&inv)
	if !strings.HasPrefix(inv.Token, "kelso_inv_") || inv.URL != "https://gw.test/invite#"+inv.Token {
		t.Fatalf("invite = %+v", inv)
	}
	_, secret, err := team.ParseInvite(inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if r := tw.do(http.MethodPost, "/v1/invites/lookup", map[string]any{"token": inv.Token}, client, "web"); r.code != http.StatusOK ||
		!strings.Contains(string(r.body), `"workspace":"Acme"`) || strings.Contains(string(r.body), secret) {
		t.Fatalf("lookup: %d %s", r.code, r.body)
	}
	if r := tw.do(http.MethodPost, "/v1/invites/lookup", map[string]any{"token": inv.Token + "x"}, client, "web"); r.code != http.StatusGone {
		t.Fatalf("lookup of a bad token: %d %s", r.code, r.body)
	}
	// The list never shows a token.
	if r := tw.send(owner, http.MethodGet, "/v1/admin/invites", nil); r.code != http.StatusOK || strings.Contains(string(r.body), secret) {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	// A passkey that names no account: refused, and nothing spent.
	if r := tw.do(http.MethodPost, "/v1/invites/accept", acceptBody(inv.Token), client, "web", "X-Fake-Unauthenticated", "1"); r.code != http.StatusUnauthorized {
		t.Fatalf("accept without an account: %d %s", r.code, r.body)
	}
	tw.ways.acc = core.AccountID(tw.fix.Account("Dana"))
	r = tw.do(http.MethodPost, "/v1/invites/accept", acceptBody(inv.Token), client, "web", "X-Fake-Unauthenticated", "1")
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"roles":["member"]`) ||
		!strings.Contains(r.h.Get("Set-Cookie"), "invite-session") {
		t.Fatalf("accept: %d %s %v", r.code, r.body, r.h)
	}
	if got := tw.ways.got[len(tw.ways.got)-1]; got.ChallengeID != "wch_x" || string(got.Credential) != `{"id":"x"}` {
		t.Fatalf("the assertion reached authn as %+v", got)
	}
	if r := tw.do(http.MethodPost, "/v1/invites/accept", acceptBody(inv.Token), client, "web", "X-Fake-Unauthenticated", "1"); r.code != http.StatusGone {
		t.Fatalf("accept twice: %d %s", r.code, r.body)
	}
	// A new account by registration, without any session: options, then the registration.
	r = tw.send(owner, http.MethodPost, "/v1/admin/invites", map[string]any{"role": "member"}, "Kelso-Step-Up", stepUpHeader())
	var inv2 struct{ Token string }
	r.json(&inv2)
	if r := tw.do(http.MethodPost, "/v1/invites/register/options", map[string]any{"token": inv2.Token, "display_name": "Nia"},
		client, "web", "X-Fake-Unauthenticated", "1"); r.code != http.StatusOK || !strings.Contains(string(r.body), `"challenge_id":"wch_x"`) {
		t.Fatalf("options: %d %s", r.code, r.body)
	}
	r = tw.do(http.MethodPost, "/v1/invites/register", map[string]any{"token": inv2.Token, "challenge_id": "wch_x",
		"name": "laptop", "credential": map[string]any{"id": "y"}}, client, "web", "X-Fake-Unauthenticated", "1")
	if r.code != http.StatusOK || !strings.Contains(r.h.Get("Set-Cookie"), "invite-session") {
		t.Fatalf("register: %d %s", r.code, r.body)
	}
	if got := tw.ways.got[len(tw.ways.got)-1]; got.Name != "laptop" || string(got.Credential) != `{"id":"y"}` {
		t.Fatalf("the registration reached authn as %+v", got)
	}
	if r := tw.do(http.MethodPost, "/v1/invites/register/options", map[string]any{"token": inv2.Token, "display_name": "Nia"},
		client, "web", "X-Fake-Unauthenticated", "1"); r.code != http.StatusGone {
		t.Fatalf("options after the join: %d %s", r.code, r.body)
	}
	// Canary: the token's secret reaches no log line (the API server's and the team service's, at debug; the
	// gateway writes no access log of its own) and no audit entry.
	_, secret2, err := team.ParseInvite(inv2.Token)
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{secret, secret2} {
		if strings.Contains(tw.logs.String(), sec) {
			t.Fatal("an invite secret is in the request log")
		}
	}
	for _, log := range []*fakes.AuditLog{tw.taudit, tw.audit} {
		for _, e := range log.Entries() {
			for _, v := range e.Fields {
				if s, ok := v.(string); ok && strings.Contains(s, secret) {
					t.Fatalf("the invite secret is in %s", e.Event)
				}
			}
		}
	}
}

func TestTeamRoutesUsersAndLeave(t *testing.T) {
	tw := newTeamWorld(t)
	adminID := core.UserID(tw.fix.Member(string(tw.dbWsp), tw.fix.Account("Ada"), "ada", "admin"))
	bobID := core.UserID(tw.fix.Member(string(tw.dbWsp), tw.fix.Account("Bob"), "bob", "member"))
	admin := tw.user(adminID, core.ScopeAdminUsers)

	if r := tw.send(admin, http.MethodGet, "/v1/admin/users", nil); r.code != http.StatusOK || !strings.Contains(string(r.body), `"complete":true`) {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	if r := tw.send(tw.user(bobID, core.ScopeOpsRead), http.MethodGet, "/v1/admin/users", nil); r.code != http.StatusForbidden {
		t.Fatalf("a member lists users: %d", r.code)
	}
	// A page offers automation that outlasts a person only to people with colleagues, and an agent hears nothing of them.
	if r := tw.send(admin, http.MethodGet, "/v1/me", nil); !strings.Contains(string(r.body), `"with_others":true`) {
		t.Fatalf("with colleagues: %d %s", r.code, r.body)
	}
	agent := tw.user(adminID, core.ScopeOpsRead)
	agent.ID, agent.Kind = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", ids.KindAgent
	agent.Chain.IDs = append(slices.Clone(agent.Chain.IDs), agent.ID)
	if r := tw.send(agent, http.MethodGet, "/v1/me", nil); r.code != http.StatusOK || strings.Contains(string(r.body), "with_others") {
		t.Fatalf("an agent: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodDelete, "/v1/admin/users/"+string(bobID), nil); r.problem()["code"] != "step_up_required" {
		t.Fatalf("remove without a step-up: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodDelete, "/v1/admin/users/"+string(tw.owner), nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden {
		t.Fatalf("an admin removes the owner: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodDelete, "/v1/admin/users/"+string(bobID), nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("remove: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodGet, "/v1/admin/users/"+string(bobID), nil); r.code != http.StatusOK || !strings.Contains(string(r.body), `"status":"left"`) {
		t.Fatalf("the removed user: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodPut, "/v1/admin/users/"+string(adminID)+"/roles/owner", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden {
		t.Fatalf("an admin takes owner: %d %s", r.code, r.body)
	}
	owner := tw.user(tw.owner, core.ScopeAdminUsers)
	if r := tw.send(owner, http.MethodDelete, "/v1/admin/users/"+string(tw.owner)+"/roles/owner", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict ||
		r.problem()["code"] != "last_owner" {
		t.Fatalf("demote the last owner: %d %s", r.code, r.body)
	}
	// Leaving names the caller's workspace; another name is not_a_member.
	if r := tw.send(owner, http.MethodPost, "/v1/me/memberships/wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa/leave", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden ||
		r.problem()["code"] != "not_a_member" {
		t.Fatalf("leave another workspace: %d %s", r.code, r.body)
	}
	if r := tw.send(owner, http.MethodPost, "/v1/me/memberships/"+string(tw.dbWsp)+"/leave", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict {
		t.Fatalf("the last owner leaves: %d %s", r.code, r.body)
	}
	if r := tw.send(admin, http.MethodPost, "/v1/me/memberships/"+string(tw.dbWsp)+"/leave", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("leave: %d %s", r.code, r.body)
	}
}

// /v1/me names the person, as the team list does: the name given on the invite or set by an admin, for the user's
// web session and for their devices (a member reads it without admin:users).
func TestMeNamesTheUser(t *testing.T) {
	tw := newTeamWorld(t)
	ada := core.UserID(tw.fix.Member(string(tw.dbWsp), tw.fix.Account("ada"), "ada", "member"))
	tw.fix.Exec(`UPDATE users SET display_name = 'Ada Lovelace' WHERE id = $1`, string(ada))
	var me struct {
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
	}
	tw.send(tw.user(ada), http.MethodGet, "/v1/me", nil).json(&me)
	if me.Handle != "ada" || me.DisplayName != "Ada Lovelace" {
		t.Fatalf("me: %+v", me)
	}
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	p := core.Principal{Workspace: tw.dbWsp, ID: dev, Kind: ids.KindDevice, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(ada), dev}}}
	me.DisplayName = ""
	tw.send(p, http.MethodGet, "/v1/me", nil).json(&me)
	if me.DisplayName != "Ada Lovelace" {
		t.Fatalf("a device's me: %+v", me)
	}
}
