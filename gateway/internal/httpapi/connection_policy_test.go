package httpapi_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
)

// TestPersonalPolicyRoutes: GET|PUT /v1/connections/{id}/policy answer the connection's owner only; the owner's
// widening needs the owner's step-up; an admin gets personal_connection.
func TestPersonalPolicyRoutes(t *testing.T) {
	var ps *policy.Store
	names := &lazyNames{}
	tw := newTeamWorld(t, func(c *httpapi.Config) { c.PersonalPolicies, c.Names = lazyPersonal{&ps}, names })
	ctx := context.Background()
	st, err := store.Open(ctx, tw.db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	ps = policy.NewStore(policy.StoreConfig{WithWorkspace: st.WithWorkspace, Clock: testkit.NewClock(testkit.Epoch), Audit: &fakes.AuditLog{}})
	names.ConnectionNames = ps
	w := string(tw.dbWsp)
	bob := core.UserID(tw.fix.ManagedUser(w, "bob", "member"))
	group, con := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
	tw.fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, w, group, group)
	tw.fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'mine', 'github', 1, $3, 'active', 'local', 'personal', $4)`, w, con, group, string(bob))
	own := tw.conns.list[0]
	own.Ref.ID, own.Ref.Label, own.Ref.Scope, own.Ref.Owner = core.ConnectionID(con), "mine", "personal", bob
	tw.conns.list = append(tw.conns.list, own)
	v, err := ps.Create(ctx, tw.dbWsp, core.PrincipalID(tw.owner), "version: 1\npermissions: { shortcut: approve-writes }\nconnections: { mine: {} }\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Activate(ctx, tw.dbWsp, v.Version, core.PrincipalID(tw.owner), "", true); err != nil {
		t.Fatal(err)
	}
	path := "/v1/connections/" + con + "/policy"
	owner := tw.user(bob, core.ScopeAdminPersonalConnections)
	admin := tw.user(tw.owner, core.ScopeAdminConnections)

	r := tw.send(owner, http.MethodGet, path, nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"etag":"\"0\""`) {
		t.Fatalf("GET: %d %s", r.code, r.body)
	}
	body := map[string]any{"shortcut": "full-access", "marked": "follow", "unknown": "allow", "tool_definitions": "any", "sensitive": "mark", "rules": []any{map[string]any{"id": "no-delete",
		"match": map[string]any{"op": map[string]any{"id": []string{"github.repo.delete"}}}, "outcome": "deny"}}}
	if r := tw.send(owner, http.MethodPut, path, body); r.problem()["code"] != "step_up_required" {
		t.Fatalf("PUT widening without step-up: %d %s", r.code, r.body)
	}
	// The entry applies only as its step-up showed it (the loosening lines the verifier hands on); a step-up that
	// showed something else applies nothing.
	shown, err := ps.PersonalStepUpDetails(ctx, owner, core.ConnectionID(con), []byte(`{"shortcut":"full-access","marked":"follow","unknown":"allow","tool_definitions":"any","sensitive":"mark","rules":[{"id":"no-delete","match":{"op":{"id":["github.repo.delete"]}},"outcome":"deny"}]}`), "")
	if err != nil || len(shown) == 0 {
		t.Fatalf("details %q %v", shown, err)
	}
	tw.authn.Shown = func([32]byte) []string { return []string{policy.LooseningHeading, "- something else"} }
	if r := tw.send(owner, http.MethodPut, path, body, "Kelso-Step-Up", stepUpHeader(), "If-Match", `"0"`); r.code != http.StatusConflict {
		t.Fatalf("PUT other than shown: %d %s", r.code, r.body)
	}
	tw.authn.Shown = func([32]byte) []string { return shown }
	r = tw.send(owner, http.MethodPut, path, body, "Kelso-Step-Up", stepUpHeader(), "If-Match", `"0"`)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"shortcut":"full-access"`) ||
		!strings.Contains(string(r.body), `"marked":"follow"`) || !strings.Contains(string(r.body), `"unknown":"allow"`) || !strings.Contains(string(r.body), `"tool_definitions":"any"`) || !strings.Contains(string(r.body), `"sensitive":"mark"`) || !strings.Contains(string(r.body), `"no-delete"`) {
		t.Fatalf("PUT: %d %s", r.code, r.body)
	}
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		var b any
		if m == http.MethodPut {
			b = map[string]any{"shortcut": "read-only"}
		}
		if r := tw.send(admin, m, path, b, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || r.problem()["code"] != "personal_connection" {
			t.Fatalf("admin %s: %d %s", m, r.code, r.body)
		}
	}
	// Somebody else loosens the workspace: the entry says that the connection keeps its settings. Its owner alone lets
	// it follow again, with a step-up that showed what that loosens.
	if shown, err = ps.PersonalStepUpDetails(ctx, owner, core.ConnectionID(con), []byte(`{}`), ""); err != nil {
		t.Fatal(err)
	}
	if r := tw.send(owner, http.MethodPut, path, map[string]any{}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("back to the workspace's settings: %d %s", r.code, r.body)
	}
	wide, err := ps.Create(ctx, tw.dbWsp, core.PrincipalID(tw.owner), "version: 1\npermissions: { shortcut: full-access }\n"+
		"connections: { mine: { rules: [ { id: w, match: { op: { kind: write } }, outcome: allow } ] } }\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Activate(ctx, tw.dbWsp, wide.Version, core.PrincipalID(tw.owner), "", true); err != nil {
		t.Fatal(err)
	}
	if r := tw.send(owner, http.MethodGet, path, nil); !strings.Contains(string(r.body), `"kept":{`) || !strings.Contains(string(r.body), `"since":`) || !strings.Contains(string(r.body), "kept since") {
		t.Fatalf("GET of a connection that keeps its settings: %d %s", r.code, r.body)
	}
	if r := tw.send(owner, http.MethodGet, path, nil); !strings.Contains(string(r.body), "rule connections.github@mine.w (allow)") {
		t.Fatalf("what somebody else loosened, by the connection's name: %s", r.body)
	}
	if r := tw.send(admin, http.MethodPost, path+"/follow", nil, "Kelso-Step-Up", stepUpHeader()); r.problem()["code"] != "personal_connection" {
		t.Fatalf("an admin lets it follow: %d %s", r.code, r.body)
	}
	if r := tw.send(owner, http.MethodPost, path+"/follow", nil); r.problem()["code"] != "step_up_required" {
		t.Fatalf("follow without step-up: %d %s", r.code, r.body)
	}
	tw.authn.Shown = func([32]byte) []string { return []string{policy.LooseningHeading, "- something else"} }
	if r := tw.send(owner, http.MethodPost, path+"/follow", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict {
		t.Fatalf("follow, other than shown: %d %s", r.code, r.body)
	}
	if shown, err = ps.FollowStepUpDetails(ctx, owner, core.ConnectionID(con)); err != nil || len(shown) == 0 {
		t.Fatalf("details %q %v", shown, err)
	}
	tw.authn.Shown = func([32]byte) []string { return shown }
	if r := tw.send(owner, http.MethodPost, path+"/follow", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || strings.Contains(string(r.body), `"kept"`) {
		t.Fatalf("follow: %d %s", r.code, r.body)
	}
	// A token without a connection scope doesn't reach the route.
	if r := tw.send(tw.user(bob), http.MethodGet, path, nil); r.code != http.StatusForbidden {
		t.Fatalf("no scope: %d %s", r.code, r.body)
	}
}

// lazyNames is the store's ConnectionNames, set after the world is built.
type lazyNames struct{ httpapi.ConnectionNames }

// lazyPersonal hands the routes a store built after the world (it needs the world's database).
type lazyPersonal struct{ s **policy.Store }

func (l lazyPersonal) PersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID) (policy.PersonalPolicyView, error) {
	return (*l.s).PersonalPolicy(ctx, p, con)
}

func (l lazyPersonal) SetPersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string,
	stepUp func(context.Context) (context.Context, error)) (policy.PersonalPolicyView, policy.Change, error) {
	return (*l.s).SetPersonalPolicy(ctx, p, con, src, ifMatch, stepUp)
}

func (l lazyPersonal) FollowWorkspace(ctx context.Context, p core.Principal, con core.ConnectionID,
	stepUp func(context.Context) (context.Context, error)) (policy.PersonalPolicyView, error) {
	return (*l.s).FollowWorkspace(ctx, p, con, stepUp)
}

// The activation route: a widening activation without If-Match applies only as its step-up showed it, against the
// version active when it applies; one that showed something else applies nothing.
func TestActivationAppliesOnlyAsShown(t *testing.T) {
	lp := &lazyPolicy{}
	tw := newTeamWorld(t, func(c *httpapi.Config) { c.PolicyStore = lp })
	ctx := context.Background()
	st, err := store.Open(ctx, tw.db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	ps := policy.NewStore(policy.StoreConfig{WithWorkspace: st.WithWorkspace, Clock: testkit.NewClock(testkit.Epoch), Audit: &fakes.AuditLog{}})
	lp.PolicyStore = ps
	base, err := ps.Create(ctx, tw.dbWsp, core.PrincipalID(tw.owner), "version: 1\npermissions: { shortcut: approve-writes }\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Activate(ctx, tw.dbWsp, base.Version, core.PrincipalID(tw.owner), "", true); err != nil {
		t.Fatal(err)
	}
	wide, err := ps.Create(ctx, tw.dbWsp, core.PrincipalID(tw.owner), "version: 1\npermissions: { shortcut: full-access }\n")
	if err != nil {
		t.Fatal(err)
	}
	shown, err := ps.ActivationStepUpDetails(ctx, tw.dbWsp, strconv.Itoa(wide.Version), "")
	if err != nil || len(shown) == 0 {
		t.Fatalf("details %q %v", shown, err)
	}
	admin := tw.user(tw.owner, core.ScopeAdminPolicy)
	path := "/v1/admin/policies/" + strconv.Itoa(wide.Version) + "/activate"
	if r := tw.send(admin, http.MethodPost, path, nil); r.problem()["code"] != "step_up_required" {
		t.Fatalf("widening without step-up: %d %s", r.code, r.body)
	}
	tw.authn.Shown = func([32]byte) []string { return []string{policy.LooseningHeading, "- something else"} }
	if r := tw.send(admin, http.MethodPost, path, nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict {
		t.Fatalf("other than shown: %d %s", r.code, r.body)
	}
	if a, _ := ps.Active(ctx, tw.dbWsp); a.Version != base.Version {
		t.Fatalf("activated %d", a.Version)
	}
	tw.authn.Shown = func([32]byte) []string { return shown }
	if r := tw.send(admin, http.MethodPost, path, nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("as shown: %d %s", r.code, r.body)
	}
}

// lazyPolicy hands the routes a policy store built after the world (it needs the world's database).
type lazyPolicy struct{ core.PolicyStore }
