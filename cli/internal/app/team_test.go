package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// The team, invite, member, personal-policy, identity, provider and settings commands
// against the fake gateway, the held (202) answers of the two-person rule and the second-admin holds, the upstream
// step-up hand-off, and cancelling a pending approval.

const (
	usrA = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrB = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	usrC = "usr_cccccccccccccccccccccccccc"
)

func withTeam(g *fakegw.Gateway) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	acct := "acc_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	g.Team.Users = []gen.TeamUser{
		{Id: usrA, Account: &acct, DisplayName: "Ada", Status: gen.TeamUserStatusActive, Roles: []string{"owner"}, CreatedAt: at},
		{Id: usrB, DisplayName: "Bo", Status: gen.TeamUserStatusActive, Roles: []string{"member"}, CreatedAt: at},
		{Id: usrC, DisplayName: "Cy", Status: gen.TeamUserStatusDisabled, Roles: []string{"admin"}, CreatedAt: at},
	}
}

// heldExit checks a held change: exit 5, the approval id on stderr, who decides, nothing applied.
func heldExit(t *testing.T, r result, what string) {
	t.Helper()
	if r.code != problem.ExitApprovalPending || !strings.Contains(r.err, "apr_") || !strings.Contains(r.err, "another owner or admin") ||
		!strings.Contains(r.err, "kelso approvals wait apr_") {
		t.Fatalf("%s held: exit %d\n%s\n%s", what, r.code, r.out, r.err)
	}
}

func TestTeamListShowAndStatus(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeam(h.g)
	var users []gen.TeamUser
	r := h.run("team", "list", "--json")
	if r.code != 0 || json.Unmarshal([]byte(r.out), &users) != nil || len(users) != 3 {
		t.Fatalf("list (two pages): %d %s %s", r.code, r.out, r.err)
	}
	h.tty = true
	if r := h.run("team", "list"); r.code != 0 || !strings.Contains(r.out, "ROLES") || !strings.Contains(r.out, "Ada") {
		t.Fatalf("table: %d %s", r.code, r.out)
	}
	h.tty = false
	if m := h.run("team", "show", usrB, "--json").json(t); m["display_name"] != "Bo" {
		t.Fatalf("show: %v", m)
	}
	if r := h.run("team", "show", "usr_nobody"); r.code != 3 {
		t.Fatalf("unknown user: exit %d", r.code)
	}
	// Disabling and enabling are step-ups bound to the PATCH.
	if m := h.run("team", "disable", usrB, "--json").json(t); m["status"] != "disabled" {
		t.Fatalf("disable: %v", m)
	}
	if m := h.run("team", "enable", usrC, "--json").json(t); m["status"] != "active" {
		t.Fatalf("enable: %v", m)
	}
	if h.g.Team.SteppedUp["/v1/admin/users/{user}"] != 2 || len(h.g.Team.Patches) != 2 || *h.g.Team.Patches[0].Status != "disabled" {
		t.Fatalf("patches %+v %v", h.g.Team.Patches, h.g.Team.SteppedUp)
	}
	// Held under the two-person rule: the approval, exit 5, nothing changed.
	h.g.Team.Hold = true
	heldExit(t, h.run("team", "disable", usrA), "disable")
	if h.g.Team.Users[0].Status != gen.TeamUserStatusActive {
		t.Fatal("a held disable changed the user")
	}
}

// Removing and disabling name the shared connections that go on with the member's account before the change, and go on without the
// answer.
func TestTeamNamesSharedAccounts(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeam(h.g)
	label := "bo@acme.example"
	own, signed := gen.SameAccount, gen.SignedIn
	h.g.Team.Leaving = &gen.MemberLeaving{SharedTheirs: []gen.LeavingConnection{{Id: sharedID, Label: "github-org", Connector: "github", AccountLabel: &label, Reason: &own},
		{Id: otherID, Label: "release-bot", Connector: "github", Reason: &signed}},
		SharedUnknown: []gen.LeavingConnection{{Id: otherID, Label: "team-github", Connector: "github"}},
		Agents:        []gen.LeavingAgent{{Id: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "deploy", Offered: new(true)}}, AskedAbout: &[]gen.LeavingAgent{{Id: "agt_w", Name: "nightly"}}, Apps: []gen.LeavingApp{}, Personal: []gen.LeavingConnection{}}
	r := h.run("team", "leaving", usrB, "--json")
	if m := r.json(t); r.code != 0 || len(m["shared_theirs"].([]any)) != 2 || len(m["shared_unknown"].([]any)) != 1 || len(h.g.Team.Removed) != 0 {
		t.Fatalf("leaving: %d %s %s", r.code, r.out, r.err)
	}
	for _, verb := range []string{"disable", "remove"} {
		r := h.run("team", verb, usrB)
		if r.code != 0 || !strings.Contains(r.err, "github-org") || !strings.Contains(r.err, label) ||
			!strings.Contains(r.err, "kelso connections disable "+sharedID) || !strings.Contains(r.err, "1 other shared") ||
			!strings.Contains(r.err, "ends their agents (deploy)") || !strings.Contains(r.err, "which go on: nightly.") || !strings.Contains(r.err, "kelso team agent accept agt_aaaaaaaaaaaaaaaaaaaaaaaaaa") ||
			!strings.Contains(r.err, "github-org goes on with this member's account") || !strings.Contains(r.err, "This member signed in the shared connection release-bot") {
			t.Fatalf("%s: %d %s", verb, r.code, r.err)
		}
	}
	h.g.Team.Leaving = nil
	if r := h.run("team", "remove", usrB); r.code != 0 || len(h.g.Team.Removed) != 2 || !strings.Contains(r.err, "couldn't be read") {
		t.Fatalf("without the answer: %d %s", r.code, r.err)
	}
}

func TestTeamRemoveAndRoles(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeam(h.g)
	if r := h.run("team", "role", "add", usrB, "approver"); r.code != 0 || !slices.Equal(h.g.Team.Granted, []string{usrB + " approver"}) {
		t.Fatalf("role add: %d %s %v", r.code, r.err, h.g.Team.Granted)
	}
	if r := h.run("team", "role", "remove", usrB, "approver"); r.code != 0 || !slices.Equal(h.g.Team.Taken, []string{usrB + " approver"}) {
		t.Fatalf("role remove: %d %s", r.code, r.err)
	}
	if r := h.run("team", "role", "add", usrB); r.code != 2 {
		t.Fatalf("no role: exit %d", r.code)
	}
	h.g.Team.Drafts = draftsLeft(time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC))
	r := h.run("team", "remove", usrB)
	if r.code != 0 || !slices.Equal(h.g.Team.Removed, []string{usrB}) || !strings.Contains(r.err, "personal connections") {
		t.Fatalf("remove: %d %s", r.code, r.err)
	}
	wantDraftsLeft(t, r.err)
	h.g.Team.LastOwner = true
	if r := h.run("team", "remove", usrA); r.code != 4 || r.errJSON(t)["code"] != "last_owner" {
		t.Fatalf("last owner: %d %s", r.code, r.err)
	}
	h.g.Team.LastOwner, h.g.Team.Hold = false, true
	heldExit(t, h.run("team", "role", "add", usrB, "admin"), "role add")
	heldExit(t, h.run("team", "role", "remove", usrC, "admin"), "role remove")
	heldExit(t, h.run("team", "remove", usrC), "remove")
	if len(h.g.Team.Granted) != 1 || len(h.g.Team.Taken) != 1 || len(h.g.Team.Removed) != 1 {
		t.Fatal("a held change was applied")
	}
}

func TestTeamInvites(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	r := h.run("team", "invite", "--role", "member", "--ttl", "48h", "--json")
	m := r.json(t)
	tok, _ := m["token"].(string)
	if r.code != 0 || !strings.HasPrefix(tok, "kelso_inv_") || !strings.Contains(m["url"].(string), "/invite#kelso_inv_") ||
		!strings.Contains(r.err, "bearer link") {
		t.Fatalf("invite: %d %v %s", r.code, m, r.err)
	}
	if exp, _ := time.Parse(time.RFC3339, m["expires_at"].(string)); exp.Sub(h.g.Team.Invites[0].CreatedAt) != 48*time.Hour {
		t.Fatalf("ttl: %v", m["expires_at"])
	}
	if h.g.Team.SteppedUp["/v1/admin/invites"] != 1 {
		t.Fatal("no step-up for the invite")
	}
	for _, bad := range [][]string{{"team", "invite"}, {"team", "invite", "--role", "member", "--ttl", "soon"}} {
		if r := h.run(bad...); r.code != 2 {
			t.Fatalf("%v: exit %d", bad, r.code)
		}
	}
	if r := h.run("team", "invite", "--role", "owner"); r.code != 2 {
		t.Fatalf("owner invite: exit %d %s", r.code, r.err)
	}
	id := h.g.Team.Invites[0].Id
	var list []gen.Invite
	if r := h.run("team", "invites", "--json"); r.code != 0 || json.Unmarshal([]byte(r.out), &list) != nil || len(list) != 1 || list[0].Token != nil {
		t.Fatalf("invites: %d %s", r.code, r.out)
	}
	if r := h.run("team", "uninvite", id); r.code != 0 || !slices.Equal(h.g.Team.Uninvited, []string{id}) {
		t.Fatalf("uninvite: %d %s", r.code, r.err)
	}
}

// The member and personal policy routes take a connection id; the commands take its id or label, resolved like the
// other connection commands.
const (
	sharedID   = conID
	personalID = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	otherID    = "con_cccccccccccccccccccccccc"
)

func withTeamConnections(h *harness) {
	conn := func(id, label string, scope gen.ConnectionScope) gen.Connection {
		return gen.Connection{Id: id, Label: label, Connector: "github", ConnectorMajor: 1, Status: gen.ConnectionStatusActive,
			Origin: gen.ConnectionOriginTunnel, Scope: scope, Health: gen.ConnectionHealthUnknown, BrokerGroup: "default"}
	}
	h.g.Connections = []gen.Connection{conn(sharedID, "github-org", gen.ConnectionScopeShared),
		conn(personalID, "my-gmail", gen.ConnectionScopePersonal), conn(otherID, "team-github", gen.ConnectionScopeShared)}
}

func TestConnectionMembers(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeamConnections(h)
	if m := h.run("connections", "members", "github-org", "--json").json(t); m["everyone"] != true {
		t.Fatalf("unset is everyone: %v", m)
	}
	// Narrowing from everyone to two users needs no step-up.
	if r := h.run("connections", "members", "github-org", "--users", usrA+","+usrB, "--json"); r.code != 0 ||
		h.g.Team.SteppedUp["/v1/admin/connections/{connection}/members"] != 0 || len(h.g.Team.Members[sharedID].Users) != 2 {
		t.Fatalf("narrow: %d %s %v", r.code, r.err, h.g.Team.SteppedUp)
	}
	// Adding a user widens: the gateway asks for a step-up, and the CLI gets one and sends the change again, bound to
	// the connection's id.
	if r := h.run("connections", "members", "github-org", "--users", usrA+","+usrB+","+usrC, "--json"); r.code != 0 ||
		h.g.Team.SteppedUp["/v1/admin/connections/{connection}/members"] != 1 || len(h.g.Team.Members[sharedID].Users) != 3 {
		t.Fatalf("widen: %d %s %v", r.code, r.err, h.g.Team.SteppedUp)
	}
	if sr := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]; sr.Params == nil || (*sr.Params)["connection"] != sharedID {
		t.Fatalf("the step-up binds %v", sr.Params)
	}
	// An agent of the workspace joins the list, and the people on it stay.
	if r := h.run("connections", "members", "github-org", "--agents", "agt_wwwwwwwwwwwwwwwwwwwwwwwwww", "--json"); r.code != 0 ||
		h.g.Team.SteppedUp["/v1/admin/connections/{connection}/members"] != 2 || len(h.g.Team.Members[sharedID].Users) != 3 || h.g.Team.Members[sharedID].Agents == nil {
		t.Fatalf("an agent: %d %s %+v", r.code, r.err, h.g.Team.Members[sharedID])
	}
	// The id works as well as the label.
	if r := h.run("connections", "members", sharedID, "--everyone", "--json"); r.code != 0 || !h.g.Team.Members[sharedID].Everyone {
		t.Fatalf("everyone: %d %s", r.code, r.err)
	}
	if r := h.run("connections", "members", "github-org", "--everyone", "--users", usrA); r.code != 2 {
		t.Fatalf("both: exit %d", r.code)
	}
	if r := h.run("connections", "members", "no-such-label"); r.code == 0 || r.errJSON(t)["code"] != "not_found" {
		t.Fatalf("unknown label: %d %s", r.code, r.err)
	}
}

func TestConnectionsPersonalPolicy(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeamConnections(h)
	etag := `"1"`
	sc := gen.Shortcut("read-only")
	h.g.Team.Personal = map[string]gen.PersonalPolicy{personalID: {Shortcut: &sc, Etag: &etag}}
	for _, ref := range []string{"my-gmail", personalID} {
		if m := h.run("connections", "policy", "get", ref, "--json").json(t); m["shortcut"] != "read-only" {
			t.Fatalf("get %s: %v", ref, m)
		}
	}
	if r := h.run("connections", "policy", "get", "team-github"); r.code != 4 || r.errJSON(t)["code"] != "personal_connection" {
		t.Fatalf("an admin on another's entry: %d %s", r.code, r.err)
	}
	if r := h.run("connections", "policy", "get", "no-such-label"); r.code == 0 || r.errJSON(t)["code"] != "not_found" {
		t.Fatalf("unknown label: %d %s", r.code, r.err)
	}
	// A narrowing PUT goes without a step-up, under If-Match from the entry the CLI read.
	r := h.runIn(`{"shortcut":"read-only","rules":[]}`, "connections", "policy", "set", "my-gmail", "--file", "-", "--json")
	if r.code != 0 || len(h.g.Team.PolicyPuts) != 1 || h.g.Team.PolicyMatch[0] != etag ||
		h.g.Team.SteppedUp["/v1/connections/{connection}/policy"] != 0 {
		t.Fatalf("narrow: %d %s %v", r.code, r.err, h.g.Team.PolicyMatch)
	}
	// A widening one asks for the owner's step-up, bound to the entry (by the connection's id) and its version.
	h.g.Team.PersonalWidens = true
	r = h.runIn(`{"shortcut":"approve-writes"}`, "connections", "policy", "set", "my-gmail", "--file", "-", "--json")
	if r.code != 0 || h.g.Team.SteppedUp["/v1/connections/{connection}/policy"] != 1 || h.g.Team.PolicyMatch[1] != `"2"` {
		t.Fatalf("widen: %d %s %v %v", r.code, r.err, h.g.Team.PolicyMatch, h.g.Team.SteppedUp)
	}
	if sr := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]; sr.ExpectedVersion == nil || *sr.ExpectedVersion != `"2"` ||
		sr.Params == nil || (*sr.Params)["connection"] != personalID {
		t.Fatalf("the step-up doesn't bind the entry and its version: %+v", sr)
	}
	if r := h.runIn(`[1]`, "connections", "policy", "set", "my-gmail", "--file", "-"); r.code != 2 {
		t.Fatalf("not an object: exit %d", r.code)
	}
}

// A connection that keeps its settings says so with what following would loosen; following takes one step-up bound to
// the connection, and none when there is nothing to follow.
func TestConnectionsPolicyFollow(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withTeamConnections(h)
	kept := &gen.KeptSettings{Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Kept: []string{"Other changes was Ask first"},
		Loosened: []string{"rule mails (deny) is gone"}}
	h.g.Team.Personal = map[string]gen.PersonalPolicy{personalID: {Kept: kept}}
	if r := h.run("connections", "policy", "get", "my-gmail"); r.code != 0 || !strings.Contains(r.err, "keeps the settings it had") ||
		!strings.Contains(r.err, "Other changes was Ask first") || !strings.Contains(r.err, "for every connection, also for this one") ||
		!strings.Contains(r.err, "rule mails (deny) is gone") || !strings.Contains(r.err, "kelso connections policy follow "+personalID) {
		t.Fatalf("get: %d %s", r.code, r.err)
	}
	const route = "/v1/connections/{connection}/policy/follow"
	r := h.run("connections", "policy", "follow", "my-gmail", "--json")
	if r.code != 0 || h.g.Team.SteppedUp[route] != 1 || !slices.Equal(h.g.Team.Followed, []string{personalID}) {
		t.Fatalf("follow: %d %s %v %v", r.code, r.err, h.g.Team.SteppedUp, h.g.Team.Followed)
	}
	if sr := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]; sr.Params == nil || (*sr.Params)["connection"] != personalID {
		t.Fatalf("the step-up doesn't bind the connection: %+v", sr)
	}
	if r := h.run("connections", "policy", "follow", "my-gmail"); r.code != 0 || !strings.Contains(r.err, "follows the workspace already") ||
		h.g.Team.SteppedUp[route] != 1 || len(h.g.Team.Followed) != 1 {
		t.Fatalf("nothing kept: %d %s %v", r.code, r.err, h.g.Team.Followed)
	}
}

// A version that would trust more on another member's personal connection isn't activated: the CLI names the connection
// and the option that trusts it on the shared ones only, which stores and activates that in one step. A refusal the option
// can't cure doesn't offer it.
func TestPolicyTrustShared(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Policy.Refuses = &gen.PersonalRefusal{Reasons: []string{"personal connection bob-mail: trust.connectors.google.domains adds an entry"}, TrustShared: true}
	file := writeFile(t, "wide.yaml", "rules: [] # widen\n")
	r := h.run("policy", "apply", file)
	if r.code != clierr.ExitDenied || !strings.Contains(r.err, "bob-mail") || !strings.Contains(r.err, "--trust-shared") || len(h.g.Policy.Activations) != 0 {
		t.Fatalf("refused: %d %s %v", r.code, r.err, h.g.Policy.Activations)
	}
	n := len(h.g.Policy.Versions)
	r = h.run("policy", "apply", file, "--trust-shared")
	d := h.g.Policy.Drafts
	if r.code != 0 || len(d) != 1 || d[0].Kind != gen.PolicyRuleDraftKindTrustShared || d[0].Source == nil || !strings.Contains(*d[0].Source, "widen") ||
		!slices.Equal(h.g.Policy.Activations, []int{n + 2}) {
		t.Fatalf("shared only: %d %s, drafts %+v, activated %v", r.code, r.err, d, h.g.Policy.Activations)
	}
	h.g.Policy.Refuses.TrustShared = false
	r = h.run("policy", "apply", file, "--trust-shared")
	if r.code != clierr.ExitDenied || strings.Contains(r.err, "--trust-shared") || len(h.g.Policy.Activations) != 1 || len(h.g.Policy.Drafts) != 1 {
		t.Fatalf("no such way out: %d %s", r.code, r.err)
	}
}

// A loosening that leaves other members' personal connections as they are names them.
func TestLooseningNamesWhatKeepsItsSettings(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Perms.Keeps = []string{"bob-mail"}
	if r := h.run("permissions", "set", "--shortcut", "full-access"); r.code != 0 || !strings.Contains(r.err, "keep the settings they have") || !strings.Contains(r.err, "bob-mail") {
		t.Fatalf("permissions: %d %s", r.code, r.err)
	}
	h.g.Policy.Keeps = []string{"bob-mail"}
	if r := h.run("policy", "apply", writeFile(t, "wide.yaml", "rules: [] # widen\n")); r.code != 0 || !strings.Contains(r.err, "bob-mail") {
		t.Fatalf("policy apply: %d %s", r.code, r.err)
	}
}

func TestIdentitiesAndLeave(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h.g.Team.Links = []gen.LinkedIdentity{{Id: "oil_1", Idp: "idp_x", Issuer: "https://idp.example", Subject: "s-1", CreatedAt: at}}
	var links []gen.LinkedIdentity
	if r := h.run("identities", "list", "--json"); r.code != 0 || json.Unmarshal([]byte(r.out), &links) != nil || len(links) != 1 {
		t.Fatalf("list: %d %s", r.code, r.out)
	}
	if r := h.run("identities", "unlink", "oil_1"); r.code != 0 || !slices.Equal(h.g.Team.Unlinked, []string{"oil_1"}) {
		t.Fatalf("unlink: %d %s", r.code, r.err)
	}
	// Leaving names the session's workspace by default; the last owner can't.
	h.g.Team.LastOwner = true
	if r := h.run("workspace", "leave"); r.code != 4 || r.errJSON(t)["code"] != "last_owner" {
		t.Fatalf("last owner: %d %s", r.code, r.err)
	}
	h.g.Team.LastOwner = false
	h.g.Team.Drafts = draftsLeft(time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC))
	r := h.run("workspace", "leave")
	if r.code != 0 || !slices.Equal(h.g.Team.Left, []string{fakegw.Workspace}) || !strings.Contains(r.err, "kelso logout") {
		t.Fatalf("leave: %d %s %v", r.code, r.err, h.g.Team.Left)
	}
	wantDraftsLeft(t, r.err)
}

func TestIdentityProviders(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	// The secret comes from standard input, never from an argument.
	r := h.runIn("s3cret\n", "idp", "add", "--issuer", "https://idp.example", "--client-id", "kelso", "--client-auth",
		"client_secret_basic", "--client-secret-stdin", "--amr-any", "hwk,swk", "--json")
	if r.code != 0 || len(h.g.Team.Providers) != 1 || *h.g.Team.IdpInputs[0].ClientSecret != "s3cret" ||
		strings.Contains(r.out+r.err, "s3cret") {
		t.Fatalf("add: %d %s %s", r.code, r.out, r.err)
	}
	// The summary the person confirms never shows it (the step-up binds the body as sent, secret included).
	if sum := h.g.StepUpSummaries[len(h.g.StepUpSummaries)-1]; strings.Contains(sum, "s3cret") {
		t.Fatalf("the step-up summary shows the secret: %s", sum)
	}
	id := h.g.Team.Providers[0].Id
	if r := h.run("idp", "list", "--json"); r.code != 0 || !strings.Contains(r.out, id) {
		t.Fatalf("list: %d %s", r.code, r.out)
	}
	if m := h.run("idp", "show", id, "--json").json(t); m["client_id"] != "kelso" {
		t.Fatalf("show: %v", m)
	}
	// set merges the flags over the provider as it is, under its ETag; what isn't named is kept.
	if r := h.run("idp", "set", id, "--skew-seconds", "30", "--json"); r.code != 0 || len(h.g.Team.IdpInputs) != 2 {
		t.Fatalf("set: %d %s", r.code, r.err)
	}
	in := h.g.Team.IdpInputs[1]
	if in.Issuer != "https://idp.example" || in.SkewSeconds == nil || *in.SkewSeconds != 30 || in.AmrAny == nil ||
		!slices.Equal(*in.AmrAny, []string{"hwk", "swk"}) || in.ClientSecret != nil || h.g.Team.IdpIfMatch[0] == "" {
		t.Fatalf("merged input %+v %v", in, h.g.Team.IdpIfMatch)
	}
	if r := h.run("idp", "set", id); r.code != 2 {
		t.Fatalf("nothing to change: exit %d", r.code)
	}
	// A list given empty clears it (an empty array, not null, which keeps it); a flag in its place is refused.
	if r := h.run("idp", "set", id, "--amr-any", "", "--extra-scopes", "urn:example:org:id:42", "--json"); r.code != 0 {
		t.Fatalf("set an empty list: %d %s", r.code, r.err)
	}
	in = h.g.Team.IdpInputs[len(h.g.Team.IdpInputs)-1]
	if in.AmrAny == nil || len(*in.AmrAny) != 0 || in.ExtraScopes == nil || !slices.Equal(*in.ExtraScopes, []string{"urn:example:org:id:42"}) {
		t.Fatalf("cleared input %+v", in)
	}
	if r := h.run("idp", "set", id, "--amr-any", "--no-browser"); r.code != 2 || !strings.Contains(r.err, "looks like a flag") {
		t.Fatalf("a flag as the list: %d %s", r.code, r.err)
	}
	// A key the provider made comes from standard input, never from an argument, and isn't shown.
	pemKey := "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIKELSOCANARYKEYKELSOCANARYKEYKELSOCANARY0\n-----END PRIVATE KEY-----\n"
	r = h.runIn(pemKey, "idp", "set", id, "--client-key-stdin", "--client-key-id", "made-1", "--json")
	in = h.g.Team.IdpInputs[len(h.g.Team.IdpInputs)-1]
	if r.code != 0 || in.ClientKey == nil || !strings.Contains(*in.ClientKey, "BEGIN PRIVATE KEY") || in.ClientKeyId == nil ||
		*in.ClientKeyId != "made-1" || strings.Contains(r.out+r.err, "KELSOCANARY") {
		t.Fatalf("client key: %d %s %s", r.code, r.out, r.err)
	}
	if sum := h.g.StepUpSummaries[len(h.g.StepUpSummaries)-1]; strings.Contains(sum, "KELSOCANARY") || !strings.Contains(sum, "client key") {
		t.Fatalf("the step-up summary: %s", sum)
	}
	// Held for a second owner or admin (kelso.settings.idp@1).
	h.g.Team.Hold = true
	heldExit(t, h.run("idp", "set", id, "--amr-any", "pwd"), "idp set")
	if r := h.run("idp", "remove", id); r.code != 0 || !slices.Equal(h.g.Team.IdpRemoved, []string{id}) {
		t.Fatalf("remove: %d %s", r.code, r.err)
	}
	heldExit(t, h.run("idp", "add", "--issuer", "https://idp2.example", "--client-id", "k", "--client-auth", "private_key_jwt"), "idp add")
}

func TestSettingsConfirmationsAndTeam(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	if m := h.run("settings", "confirmations", "show", "--json").json(t); m["method"] != "per_person" {
		t.Fatalf("show: %v", m)
	}
	// A switch is always held for a second owner or admin; the settings not named keep their values (never turned
	// off by omission).
	heldExit(t, h.run("settings", "confirmations", "set", "--method", "upstream", "--floor-passkey", "on"), "confirmations")
	if p := h.g.Team.ConfirmPuts; len(p) != 1 || p[0].Method != "upstream" || !*p[0].FloorPasskey || *p[0].AllowPasswordOnly {
		t.Fatalf("put %+v", p)
	}
	// The PUT is made over the settings read: If-Match, which the step-up binds as expected_version.
	if sr := h.g.StepUpRequests; len(sr) == 0 || sr[len(sr)-1].ExpectedVersion == nil || *sr[len(sr)-1].ExpectedVersion != `"per_person-false-false"` {
		t.Fatalf("step-up requests %+v", sr)
	}
	if r := h.run("settings", "confirmations", "set", "--allow-password-only", "on"); r.code != 2 {
		t.Fatalf("password only without --acknowledge: exit %d", r.code)
	}
	if r := h.run("settings", "confirmations", "set"); r.code != 2 {
		t.Fatalf("nothing to change: exit %d", r.code)
	}
	if m := h.run("settings", "team", "show", "--json").json(t); m["two_person"] != "off" {
		t.Fatalf("team show: %v", m)
	}
	// With a second admin and no choice it says so, beside the output; a choice ends that.
	undecided := true
	h.g.Team.Team.TwoPersonUndecided = &undecided
	if r := h.run("settings", "team", "show"); r.code != 0 || !strings.Contains(r.err, "--two-person on, or off") {
		t.Fatalf("undecided: %d %s", r.code, r.err)
	}
	// Turning the rule on narrows: no step-up.
	if r := h.run("settings", "team", "set", "--two-person", "on", "--json"); r.code != 0 || h.g.Team.SteppedUp["/v1/admin/settings/team"] != 0 {
		t.Fatalf("on: %d %s", r.code, r.err)
	}
	if r := h.run("settings", "team", "show"); strings.Contains(r.err, "nobody has chosen") {
		t.Fatalf("decided: %s", r.err)
	}
	// Turning it off widens: a step-up, and held while the rule holds.
	heldExit(t, h.run("settings", "team", "set", "--two-person", "off"), "two-person off")
	if h.g.Team.SteppedUp["/v1/admin/settings/team"] != 1 || *h.g.Team.Team.TwoPerson != "on" {
		t.Fatalf("off: %v %v", h.g.Team.SteppedUp, h.g.Team.Team)
	}
	// The invite lifetime: shorter at once, longer a step-up held while the rule holds; one setting a PUT.
	if r := h.run("settings", "team", "set", "--invite-ttl", "48h", "--json"); r.code != 0 || r.json(t)["invite_ttl"] != float64(48*3600) ||
		h.g.Team.SteppedUp["/v1/admin/settings/team"] != 1 {
		t.Fatalf("shorter: %d %s %s", r.code, r.out, r.err)
	}
	heldExit(t, h.run("settings", "team", "set", "--invite-ttl", "240h"), "invite ttl longer")
	if h.g.Team.SteppedUp["/v1/admin/settings/team"] != 2 || *h.g.Team.Team.InviteTtl != 48*3600 {
		t.Fatalf("longer: %v %v", h.g.Team.SteppedUp, h.g.Team.Team)
	}
	for _, args := range [][]string{{}, {"--two-person", "on", "--invite-ttl", "48h"}, {"--invite-ttl", "30s"}} {
		if r := h.run(append([]string{"settings", "team", "set"}, args...)...); r.code != 2 {
			t.Fatalf("%v: exit %d %s", args, r.code, r.err)
		}
	}
	if m := h.run("settings", "team", "show", "--json").json(t); m["invite_ttl_default"] != float64(7*24*3600) {
		t.Fatalf("show: %v", m)
	}
}

// The policy activation and the permission settings answer 202 when the two-person rule holds them.
func TestPolicyActivateHeld(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Policy.HoldActivations = true
	h.g.Policy.Versions = []gen.PolicyVersion{{Version: 1, Active: true, Hash: "h1"}, {Version: 2, Widening: true, Hash: "h2"}}
	heldExit(t, h.run("policy", "activate", "2"), "activate")
}

func TestApprovalsCancel(t *testing.T) {
	h := newHarness(t)
	h.login()
	const id = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h.g.Approvals = map[string]*gen.Approval{id: {Id: id, Status: gen.ApprovalStatusPending, Summary: "Merge PR 7",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}}
	r := h.run("approvals", "cancel", id, "--json")
	if r.code != 0 || r.json(t)["status"] != "cancelled" || !slices.Equal(h.g.Team.Cancelled, []string{id}) {
		t.Fatalf("cancel: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("approvals", "cancel", id); r.code == 0 {
		t.Fatal("cancelled twice")
	}
	if r := h.run("approvals", "cancel", "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"); r.code != 3 {
		t.Fatalf("unknown: exit %d", r.code)
	}
	// The note after a cancel: to ask for something else, a new request.
	h.g.Approvals[id].Status = gen.ApprovalStatusPending
	if r := h.run("approvals", "cancel", id); r.code != 0 || !strings.Contains(r.err, "Cancelled "+id+". To ask for something else, send a new request.") {
		t.Fatalf("cancel note: %d %s", r.code, r.err)
	}
	// The help says a pending request is never edited: cancel it and send a new one.
	if r := h.run("approvals", "cancel", "--help"); !strings.Contains(r.out, "never edited") || !strings.Contains(r.out, "send a new request") {
		t.Fatalf("help:\n%s", r.out)
	}
}

// In the upstream method (ADR-0027 §2.6) a step-up is a confirmation challenge: the CLI hands it to the browser,
// polls GET /v1/confirm/{id} and repeats its request with {challenge_id, method: "upstream"}.
func TestStepUpThroughTheProvider(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []string
		floor    bool
		exit     int
		code     string
		want     string
	}{
		{name: "confirmed", statuses: []string{"pending", "confirmed"}, want: "identity provider"},
		{name: "floor", statuses: []string{"pending", "upstream_ok", "confirmed"}, floor: true, want: "then your passkey"},
		{name: "denied", statuses: []string{"pending", "denied"}, exit: 4, code: "step_up_denied", want: "denied"},
		{name: "expired", statuses: []string{"expired"}, exit: 4, code: "step_up_required", want: "run the command again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.loginAdmin()
			withTeam(h.g)
			h.g.UpstreamStepUp, h.g.ConfirmStatuses, h.g.ConfirmFloor = true, tc.statuses, tc.floor
			// The poll's deadline is on a fake clock its sleeps advance: a poll that ignored denied would end at the
			// deadline (step_up_required) at once, not hang.
			clock := h.fakeClock()
			start := clock.Now()
			r := h.run("team", "role", "add", usrB, "approver")
			if r.code != tc.exit || !strings.Contains(r.err, tc.want) {
				t.Fatalf("exit %d, want %d:\n%s", r.code, tc.exit, r.err)
			}
			if polled := clock.Now().Sub(start); polled > time.Minute {
				t.Fatalf("polled for %s of the confirmation's 5 minutes", polled)
			}
			if tc.exit != 0 {
				if r.errJSON(t)["code"] != tc.code || len(h.g.Team.Granted) != 0 {
					t.Fatalf("%s: %v", r.err, h.g.Team.Granted)
				}
				return
			}
			if !slices.Equal(h.g.Team.Granted, []string{usrB + " approver"}) || !strings.Contains(r.err, "/step-up/cch_") {
				t.Fatalf("granted %v\n%s", h.g.Team.Granted, r.err)
			}
		})
	}
}

func TestPermissionsSetHeld(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Perms.HoldWidenings = true
	heldExit(t, h.run("permissions", "set", "--outward", "allow"), "permissions")
	if len(h.g.Perms.Puts) != 0 {
		t.Fatal("a held change was saved")
	}
}

// A gateway answer that echoes the client secret is masked in everything the CLI prints, text and JSON.
func TestIdentityProviderSecretMaskedInErrors(t *testing.T) {
	const secret = "s3cr3t-echoed-by-the-gateway"
	for _, format := range [][]string{nil, {"--json"}} {
		h := newHarness(t)
		h.loginAdmin()
		h.g.Team.EchoSecret = true
		args := append([]string{"idp", "add", "--issuer", "https://idp.example", "--client-id", "kelso", "--client-auth",
			"client_secret_basic", "--client-secret-stdin"}, format...)
		r := h.runIn(secret+"\n", args...)
		if r.code == 0 || len(h.g.Team.IdpInputs) != 1 || strings.Contains(r.out+r.err, secret) || !strings.Contains(r.err, "***") {
			t.Fatalf("%v: %d %s %s", format, r.code, r.out, r.err)
		}
	}
}

// Confirmation settings changed between the CLI's read and its PUT: the gateway answers conflict and nothing is
// asked for.
func TestSettingsConfirmationsConcurrentChange(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Team.ConfirmChangedAfterRead = true
	r := h.run("settings", "confirmations", "set", "--method", "upstream")
	if r.code == 0 || r.errJSON(t)["code"] != "conflict" || len(h.g.Team.ConfirmPuts) != 0 {
		t.Fatalf("concurrent change: %d %s", r.code, r.err)
	}
}
