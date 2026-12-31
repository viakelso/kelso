package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	kelso "viakelso.com/kelso/sdk/go"
)

// TestTeamFlow runs the team flow (14 Team mode, 29 Invitations), against the real gateway, broker and CLI: a team of
// three (owner, admin, member) joins by invites; a quorum of two approves a write on a shared connection; the admin
// can't see, decide on or widen the member's personal connection; a widening needs a second admin; and the leave
// procedure revokes the member.
func TestTeamFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install with the owner's passkey; a broker and a shared GitHub connection")
	w.initGateway()
	w.startGateway()
	owner := newBrowser(t, w)
	owner.enrol(w.enrol)
	owner.signIn()
	w.owner = owner
	h := w.joinBroker(owner, "broker-a")
	gh := w.addGitHubAtBroker(owner, h, "github")

	step("the sole admin sets a quorum of two for GitHub writes (a widening: new approvers; the passkey alone)")
	ocli := w.newCLI("owner-cli")
	ocli.login(owner)
	ocli.loginAdmin(owner)
	quorum, _ := ocli.addRule(owner, map[string]any{
		"id":        "github-writes-two-approvers",
		"match":     map[string]any{"connection": []string{gh.Label}, "op": map[string]any{"kind": []string{"write"}}},
		"outcome":   "ask",
		"reason":    "two people approve writes to GitHub",
		"approvers": map[string]any{"roles": []string{"owner", "admin"}, "min": 2},
	})

	step("the owner invites an admin and a member; each joins with a passkey of their own")
	admin, adminID := w.joinByInvite(owner, "admin", "Ada")
	// The admin role manages; deciding approvals is the approver role's (14 Roles), granted with a step-up.
	owner.must(http.StatusNoContent, request{method: "PUT", route: "/v1/admin/users/{user}/roles/{role}", stepUp: true,
		params: map[string]string{"user": adminID, "role": "approver"}})
	member, memberID := w.joinByInvite(owner, "member", "Mo")
	var team struct {
		TwoPerson string `json:"two_person"`
		Undecided bool   `json:"two_person_undecided"`
	}
	owner.must(http.StatusOK, request{method: "GET", route: "/v1/admin/settings/team"}).decode(t, &team)
	if team.TwoPerson != "off" || !team.Undecided {
		t.Fatalf("with two admins and no choice: %+v, want off and undecided", team)
	}
	owner.must(http.StatusOK, request{method: "PUT", route: "/v1/admin/settings/team", body: map[string]any{"two_person": "on"}}).decode(t, &team)
	if team.TwoPerson != "on" || team.Undecided {
		t.Fatalf("the owner chose the rule: %+v", team)
	}

	step("a write on the shared connection needs two of the owner and the admin")
	mcli := w.newCLI("member-cli")
	mcli.login(member)
	mag, _ := mcli.newAgent("member-agent", "--connections", gh.Label, "--ttl", "1h", "--resource", "api")
	r := mag.op(gh.Label, "github.issue.create", map[string]any{"owner": "kelso-test", "name": "widgets",
		"title": "Two approvers", "body": "from the member's agent"})
	if r.status != http.StatusAccepted {
		t.Fatalf("issue create: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	if r := member.call(request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": held.Approval.ID}}); r.status == http.StatusOK && approvalCanDecide(t, r) {
		t.Fatal("the member may decide their own agent's write on a shared connection")
	}
	owner.approve(held.Approval.ID, "github.issue.create")
	if st := approvalStatus(t, admin, held.Approval.ID); st != "pending" {
		t.Fatalf("after one of two approvals the status is %s, want pending", st)
	}
	admin.approve(held.Approval.ID, "github.issue.create")
	if done := mag.wait(held.Approval.ID); status(done) != "executed" {
		t.Fatalf("the write approved by two: %v", done)
	}
	if n := w.countRequests("api.github.com", "POST", "/repos/kelso-test/widgets/issues"); n != 1 {
		t.Fatalf("%d issue creates at GitHub, want 1", n)
	}

	step("a widening policy activation waits for a second owner or admin")
	narrowed, _ := ocli.limitAgentRepos("kelso-test/widgets") // a narrowing applies at once under the rule
	ar := owner.call(request{method: "POST", route: "/v1/admin/policies/{version}/activate", stepUp: true,
		params: map[string]string{"version": fmt.Sprint(quorum)}, ifMatch: activeETag(t, owner)})
	if ar.status != http.StatusAccepted {
		t.Fatalf("rolling back to version %d under the two-person rule: %d %s, want 202", quorum, ar.status, ar.body)
	}
	var hold struct {
		ID string `json:"id"`
	}
	ar.decode(t, &hold)
	if v := ocli.activePolicy(); v.Version != narrowed {
		t.Fatalf("the held widening is active already (version %d)", v.Version)
	}
	if r := owner.call(request{method: "GET", route: "/v1/approvals/{approval}", params: map[string]string{"approval": hold.ID}}); r.status == http.StatusOK && approvalCanDecide(t, r) {
		t.Fatal("the owner may decide their own widening")
	}
	admin.approve(hold.ID, "kelso.policy.activate")
	waitFor(t, "the approved widening to be active", 30e9, func() bool { return ocli.activePolicy().Version == quorum })

	step("the member's personal connection: the admin can't see its approvals, decide on them or widen it")
	// Its record stays visible to admins, who may disable or remove it (14 Shared and personal connections).
	var pc connection
	member.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true,
		body: map[string]any{"connector": "slack", "label": "mo-slack", "broker_group": w.brokerGroup(owner),
			"scope": "personal", "shortcut": "approve-writes"}}).decode(t, &pc)
	w.waitConnection(member, pc.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	w.sealCredential(member, pc.ID, h.sas, fakes.SlackBotToken)
	// A ceiling widens only at the broker, by its local operator (here the member's own host).
	cj, _ := json.Marshal(readWriteCeiling())
	h.cmd(string(cj), "ceiling", "apply", "--connection", pc.ID)
	w.waitConnection(member, pc.ID, "the read_write ceiling", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
	pag, _ := mcli.newAgent("member-slack-agent", "--connections", pc.Label, "--ttl", "1h", "--resource", "api")
	r = pag.op(pc.Label, "slack.message.post", map[string]any{"channel": fakes.SlackGeneral, "text": "from Mo's agent"})
	if r.status != http.StatusAccepted {
		t.Fatalf("message post on the personal connection: %d %s, want 202", r.status, r.body)
	}
	var personal heldCall
	r.decode(t, &personal)
	for _, c := range []struct {
		what string
		req  request
	}{
		{"see the approval", request{method: "GET", route: "/v1/approvals/{approval}", params: map[string]string{"approval": personal.Approval.ID}}},
		{"get a statement for the approval", request{method: "POST", route: "/v1/approvals/statements",
			body: map[string]any{"approvals": []string{personal.Approval.ID}}}},
		{"widen the connection's ceiling", request{method: "POST", route: "/v1/admin/connections/{connection}/ceiling",
			params: map[string]string{"connection": pc.ID}, body: readWriteCeiling()}},
		{"change the connection's policy", request{method: "PUT", route: "/v1/connections/{connection}/policy",
			params: map[string]string{"connection": pc.ID}, body: map[string]any{"rules": []any{}}}},
	} {
		if r := admin.call(c.req); r.status/100 == 2 {
			t.Errorf("the admin could %s on the member's personal connection: %d %s", c.what, r.status, r.body)
		}
	}
	// Nor is a step-up for it given: the step-up screen would list what the change widens, which only the owner
	// sees, so the options are refused as the change is.
	var adminMe struct{ Workspace string }
	admin.must(http.StatusOK, request{method: "GET", route: "/v1/me"}).decode(t, &adminMe)
	sreq := kelso.StepUpRequest{Workspace: adminMe.Workspace, Method: "PUT", Route: "/v1/connections/{connection}/policy",
		Params: map[string]string{"connection": pc.ID}, Body: map[string]any{"rules": []any{}}}
	sh, err := kelso.StepUpRequestHash(sreq)
	if err != nil {
		t.Fatal(err)
	}
	if r := admin.call(request{method: "POST", route: "/v1/auth/step-up/options", body: map[string]any{
		"request": map[string]any{"workspace": sreq.Workspace, "method": sreq.Method, "route": sreq.Route,
			"params": sreq.Params, "body": sreq.Body}, "request_hash": sh, "summary": "x"}}); r.status/100 == 2 ||
		!strings.Contains(string(r.body), `"personal_connection"`) {
		t.Errorf("a step-up for the member's personal connection's policy: %d %s, want personal_connection", r.status, r.body)
	}
	member.approve(personal.Approval.ID, "slack.message.post")
	if done := pag.wait(personal.Approval.ID); status(done) != "executed" {
		t.Fatalf("the member's own write on their personal connection: %v", done)
	}

	// The owner's log shows it as redacted, and still verifies (12 Verification). Each run appends nothing, so a call
	// of the member's GitHub agent moves the checkpoint on.
	expect := w.auditKeys(owner)
	waitFor(t, "a verified log with the member's entries redacted", 120*time.Second, func() bool {
		out := ocli.must("", append([]string{"audit", "verify", "--full", "--json"}, expect...)...)
		var v struct {
			OK     bool `json:"ok"`
			Report struct {
				Redacted uint64 `json:"n_redacted"`
			} `json:"report"`
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil || !v.OK {
			t.Fatalf("kelso audit verify with redacted entries: %v %s", err, tail(out, 2000))
		}
		if v.Report.Redacted > 0 {
			return true
		}
		mag.op(gh.Label, "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"})
		time.Sleep(2 * time.Second)
		return false
	})

	// A version from before the connection existed has no entry for it. It activates and stops the connection, as it would a
	// shared one: nobody is told that it keeps its settings, and its agent's writes don't go through (14 When the workspace
	// is loosened).
	pr := admin.call(request{method: "POST", route: "/v1/admin/policies/{version}/activate", stepUp: true,
		params: map[string]string{"version": fmt.Sprint(narrowed)}, ifMatch: activeETag(t, admin)})
	if pr.status != http.StatusOK || strings.Contains(string(pr.body), "keeps_settings") {
		t.Errorf("the admin activating a version without the member's personal connection: %d %s, want 200 without keeps_settings", pr.status, pr.body)
	}
	if r := pag.op(pc.Label, "slack.message.post", map[string]any{"channel": fakes.SlackGeneral, "text": "after the admin's change"}); r.status != http.StatusForbidden ||
		!strings.Contains(string(r.body), `"policy_denied"`) {
		t.Errorf("a write on the personal connection that the version doesn't list: %d %s, want policy_denied", r.status, r.body)
	}

	step("the member leaves: their sessions and agents end, their personal connection is disabled")
	// The token the agent holds now, accepted until the member leaves.
	old := mag.accessToken()
	if r := mag.getWith(old, "/v1/me"); r.status != http.StatusOK {
		t.Fatalf("the member's agent before leaving: %d %s, want 200", r.status, r.body)
	}
	owner.must(http.StatusOK, request{method: "DELETE", route: "/v1/admin/users/{user}", stepUp: true,
		params: map[string]string{"user": memberID}})
	if r := member.call(request{method: "GET", route: "/v1/me"}); r.status != http.StatusUnauthorized {
		t.Errorf("the member's web session after leaving: %d %s, want 401", r.status, r.body)
	}
	if r := mag.getWith(old, "/v1/me"); r.status != http.StatusUnauthorized ||
		!strings.Contains(r.header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Errorf("the token of the member's agent after leaving: %d %s %s, want 401 with invalid_token", r.status,
			r.header.Get("WWW-Authenticate"), r.body)
	}
	// The SDK tries to renew the refused token, is refused again and says that the sign-in is over.
	res, err := mag.c.HTTPClient(kelso.ResourceAPI).Get(w.origin + "/v1/me")
	if err == nil {
		_ = res.Body.Close()
		t.Errorf("the member's agent after leaving: status %d, want kelso.ErrSignedOut", res.StatusCode)
	} else if !errors.Is(err, kelso.ErrSignedOut) {
		t.Errorf("the member's agent after leaving: %v, want kelso.ErrSignedOut", err)
	}
	if _, stderr, err := mcli.run("", "whoami"); err == nil || !strings.Contains(stderr, "run `kelso login`") {
		t.Errorf("the member's CLI login after leaving: %v %s, want the hint to sign in", err, stderr)
	}
	var u struct {
		Status string `json:"status"`
	}
	owner.must(http.StatusOK, request{method: "GET", route: "/v1/admin/users/{user}",
		params: map[string]string{"user": memberID}}).decode(t, &u)
	if u.Status != "left" {
		t.Errorf("the member's status %q, want left", u.Status)
	}
	w.waitConnection(owner, pc.ID, "the personal connection disabled", func(c connection) bool { return c.Status == "disabled" })
}

// joinByInvite has inviter invite someone with role (a step-up), and the invitee create their account with a
// passkey of their own from the invite (29 Invitations). It returns the invitee's browser, signed in, and user id.
func (w *world) joinByInvite(inviter *browser, role, name string) (*browser, string) {
	t := w.t
	t.Helper()
	var inv struct {
		Token string `json:"token"`
		Role  string `json:"role"`
	}
	inviter.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/invites", stepUp: true,
		body: map[string]any{"role": role}}).decode(t, &inv)
	if !strings.HasPrefix(inv.Token, "kelso_inv_") || inv.Role != role {
		t.Fatalf("invite %+v", inv)
	}
	b := newBrowser(t, w)
	var offer struct {
		Role string `json:"role"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/invites/lookup", body: map[string]any{"token": inv.Token}}).decode(t, &offer)
	if offer.Role != role {
		t.Fatalf("the invite offers %q, want %q", offer.Role, role)
	}
	var opts struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/invites/register/options",
		body: map[string]any{"token": inv.Token, "display_name": name}}).decode(t, &opts)
	cred, err := b.pk.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var me struct {
		Principal string   `json:"principal"`
		Roles     []string `json:"roles"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/invites/register",
		body: map[string]any{"token": inv.Token, "challenge_id": opts.ChallengeID, "name": "virtual", "credential": cred}}).decode(t, &me)
	if !strings.Contains(fmt.Sprint(me.Roles), role) || !strings.HasPrefix(me.Principal, "usr_") {
		t.Fatalf("%s joined as %+v, want a user with role %s", name, me, role)
	}
	if r := b.call(request{method: "POST", route: "/v1/invites/lookup", body: map[string]any{"token": inv.Token}}); r.status == http.StatusOK {
		t.Fatal("the invite worked twice")
	}
	return b, me.Principal
}

// approvalStatus is an approval's status as b sees it.
func approvalStatus(t testing.TB, b *browser, id string) string {
	t.Helper()
	var a struct {
		Status string `json:"status"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": id}}).decode(t, &a)
	return a.Status
}

// approvalCanDecide reads can_decide from an approval view.
func approvalCanDecide(t testing.TB, r resp) bool {
	t.Helper()
	var a struct {
		CanDecide *bool `json:"can_decide"`
	}
	r.decode(t, &a)
	return a.CanDecide == nil || *a.CanDecide
}

// activeETag is the active policy version's ETag, for If-Match.
func activeETag(t testing.TB, b *browser) string {
	t.Helper()
	r := b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/policies/active"})
	if e := r.header.Get("ETag"); e != "" {
		return e
	}
	t.Fatal("GET /v1/admin/policies/active has no ETag")
	return ""
}
