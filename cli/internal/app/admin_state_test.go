package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// The commands the OpenAPI document named that the CLI didn't have: token families, content release, the
// connection state changes and broker approval, each against the fake gateway with the step-ups the gateway takes.

func TestTokensListAndRevoke(t *testing.T) {
	h := newHarness(t)
	h.login()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	parent := "fam_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for i, id := range []string{parent, "fam_bbbbbbbbbbbbbbbbbbbbbbbbbb", "fam_cccccccccccccccccccccccccc"} {
		until := at.Add(time.Hour)
		f := gen.TokenFamily{Id: id, Principal: "dev_x", Level: gen.Standard, Reach: gen.LoginReachAll, Scopes: []string{"ops:read"}, CreatedAt: at, ExpiresAt: &until}
		if i > 0 {
			f.Parent = &parent
		}
		h.g.Admin.Families = append(h.g.Admin.Families, f)
	}
	h.g.Admin.PageSize = 2 // every page is read
	r := h.run("tokens", "list", "--json")
	var got []gen.TokenFamily
	if r.code != 0 || json.Unmarshal([]byte(r.out), &got) != nil || len(got) != 3 {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = true
	if r := h.run("tokens", "list"); r.code != 0 || !strings.Contains(r.out, "PRINCIPAL") || !strings.Contains(r.out, parent) {
		t.Fatalf("table: %d %s", r.code, r.out)
	}
	h.tty = false
	// Revoking is narrowing: the login itself suffices.
	if r := h.run("tokens", "revoke", parent); r.code != 0 || !strings.Contains(r.err, "every token family under it") ||
		!slices.Equal(h.g.Admin.Revoked, []string{parent}) {
		t.Fatalf("revoke: %d %s", r.code, r.err)
	}
	if r := h.run("tokens", "revoke", "fam_unknown"); r.code != 3 {
		t.Fatalf("unknown family: exit %d", r.code)
	}
	if r := h.run("tokens", "revoke"); r.code != 2 {
		t.Fatalf("no family: exit %d", r.code)
	}
}

func TestContentRelease(t *testing.T) {
	h := newHarness(t)
	h.login()
	// Held: printed with the approval to wait on, exit 5.
	r := h.run("content", "release", "w_abc")
	if r.code != 5 || !slices.Equal(h.g.Admin.Releases, []string{"w_abc"}) || !strings.Contains(r.err, "kelso approvals wait apr_") {
		t.Fatalf("held: %d %s", r.code, r.err)
	}
	// --wait: the decision's outcome. Released: the value is printed; denied: exit 4.
	h.g.Admin.Decide = func(a gen.Approval) gen.ApprovalWait {
		a.Status = gen.ApprovalStatusExecuted
		res := gen.CallResult{Data: map[string]any{"value": "the released value"}}
		return gen.ApprovalWait{Approval: a, Result: &res}
	}
	if r := h.run("content", "release", "w_def", "--wait", "--timeout", "1m"); r.code != 0 || !strings.Contains(r.out, "the released value") {
		t.Fatalf("wait released: %d %s %s", r.code, r.out, r.err)
	}
	h.g.Admin.Decide = func(a gen.Approval) gen.ApprovalWait {
		a.Status = gen.ApprovalStatusDenied
		return gen.ApprovalWait{Approval: a}
	}
	if r := h.run("content", "release", "w_ghi", "--wait"); r.code != 4 || !strings.Contains(r.err, "denied") {
		t.Fatalf("wait denied: %d %s", r.code, r.err)
	}
	if r := h.run("content", "release", "w_x", "--wait", "--timeout", "soon"); r.code != 2 {
		t.Fatalf("bad timeout: exit %d", r.code)
	}
}

// withCeiling gives the test connection a stored ceiling.
func withCeiling(g *fakegw.Gateway) {
	withConnection(g)
	c := gen.Ceiling{Access: gen.CeilingAccessReadWrite, Ops: []string{"github.issue.list", "github.pull.list", "github.pull.merge"},
		Raw: gen.CeilingRawAllow, Mcp: gen.CeilingMcpRead}
	c.Rate.Rps, c.Rate.Burst, c.Rate.Concurrency = 10, 20, 4
	g.Connections[0].StoredCeiling = &c
}

// draftsLeft is an answer in which two drafts were deleted and five are left, four of them named.
func draftsLeft(first time.Time) *gen.ConnectionDrafts {
	deleted, id, channel := 2, "Q0KELSO0001", "C0KELSO0001"
	return &gen.ConnectionDrafts{Waiting: 5, Deleted: &deleted, FirstPostsAt: &first, Left: &[]gen.DraftLeft{
		{Connection: conID, Id: &id, Channel: &channel, PostsAt: &first, Code: "credential_refused"},
		{Connection: conID, PostsAt: &first, Code: "timeout", Retrying: true},
		{Connection: conID, PostsAt: &first, Code: "workspace_deleting", Retrying: true},
		{Connection: conID, PostsAt: &first, Code: "workspace_suspended", Retrying: true}}}
}

func wantDraftsLeft(t *testing.T, stderr string) {
	t.Helper()
	for _, want := range []string{"Deleted at the service: 2 drafts", "not deleted at the service: 5 drafts",
		"draft Q0KELSO0001 in C0KELSO0001 posts at 2031-03-04T05:06:07Z (credential_refused): delete it at the service",
		"draft (id unknown) posts at 2031-03-04T05:06:07Z (timeout): kelso goes on trying to delete it",
		"(workspace_deleting): kelso deletes it once the workspace's deletion is final, or after a restore",
		"(workspace_suspended): kelso deletes it once the workspace may be used again", "and 1 more"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("%q isn't in %s", want, stderr)
		}
	}
}

func TestConnectionsDisableAndRemove(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	r := h.run("connections", "disable", "github-org")
	if r.code != 0 || h.g.Connections[0].Status != gen.ConnectionStatusDisabled ||
		!strings.Contains(r.err, "kelso-broker connection enable --connection "+conID) {
		t.Fatalf("disable: %d %s", r.code, r.err)
	}
	if len(h.g.StepUpSummaries) != 0 {
		t.Fatal("disabling asked for a step-up")
	}
	if strings.Contains(r.err, "draft") {
		t.Fatalf("drafts named where there are none: %s", r.err)
	}
	// Disabling leaves the drafts at the service: it says how many, and when the first one posts.
	first := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	h.g.Connections[0].Drafts = &gen.ConnectionDrafts{Waiting: 3, FirstPostsAt: &first}
	if r := h.run("connections", "disable", "github-org"); r.code != 0 || !strings.Contains(r.err, "3 drafts kelso made with it wait") ||
		!strings.Contains(r.err, "the first posts by itself at 2031-03-04T05:06:07Z") {
		t.Fatalf("disable with drafts: %d %s", r.code, r.err)
	}
	// Deleted on its broker's host, it can't be enabled again: the drafts can only be deleted at the service.
	yes := true
	h.g.Connections[0].DeletedAtBroker = &yes
	if r := h.run("connections", "disable", "github-org"); r.code != 0 || !strings.Contains(r.err, "it can't be enabled again") ||
		!strings.Contains(r.err, "kelso can't delete any more") || !strings.Contains(r.err, "Delete them there.") || strings.Contains(r.err, "Enable the connection") {
		t.Fatalf("disable with drafts, deleted on the host: %d %s", r.code, r.err)
	}
	h.g.Connections[0].DeletedAtBroker = nil
	h.g.Connections[0].Drafts = draftsLeft(first)
	if r := h.run("connections", "disable", "nope"); r.code != 3 {
		t.Fatalf("unknown: exit %d", r.code)
	}
	// Removing takes a step-up bound to the connection's id.
	r = h.run("connections", "remove", "github-org")
	if r.code != 0 || h.g.Connections[0].Status != gen.ConnectionStatusRemoved ||
		!strings.Contains(r.err, "kelso-broker connection delete --connection "+conID) {
		t.Fatalf("remove: %d %s", r.code, r.err)
	}
	wantDraftsLeft(t, r.err)
	if strings.Contains(r.err, "hasn't disabled it yet") {
		t.Errorf("the broker has disabled it: %s", r.err)
	}
	if sr := h.g.StepUpRequests; len(sr) != 1 || sr[0].Route != "/v1/admin/connections/{connection}/remove" ||
		sr[0].Params == nil || (*sr[0].Params)["connection"] != conID || sr[0].Body != nil {
		t.Fatalf("step-up %+v", sr)
	}
	// While its broker has yet to disable it, the answer says so and names the way that works at once.
	withConnection(h.g)
	no := false
	h.g.Connections[0].DisabledAtBroker = &no
	if r := h.run("connections", "remove", conID); r.code != 0 || !strings.Contains(r.err, "its broker hasn't disabled it yet") ||
		!strings.Contains(r.err, "kelso connections disable "+conID) {
		t.Fatalf("remove, the broker not told: %d %s", r.code, r.err)
	}
	// Its broker's host deleted it before: nothing is left to run there.
	withConnection(h.g)
	h.g.Connections[0].DisabledAtBroker, h.g.Connections[0].DeletedAtBroker = &yes, &yes
	if r := h.run("connections", "remove", conID); r.code != 0 || !strings.Contains(r.err, "deleted on the broker's host") ||
		strings.Contains(r.err, "kelso-broker connection delete") {
		t.Fatalf("remove, deleted on the host: %d %s", r.code, r.err)
	}
	// Denied in the browser: nothing removed, exit 4.
	withConnection(h.g)
	h.g.StepUpOutcome = "denied"
	if r := h.run("connections", "remove", conID); r.code != 4 || h.g.Connections[0].Status != gen.ConnectionStatusActive {
		t.Fatalf("denied: %d %s", r.code, r.err)
	}
}

func TestConnectionsCeiling(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withCeiling(h.g)
	etag := fakegw.ConnectionETag(h.g.Connections[0])
	r := h.run("connections", "ceiling", "github-org", "--access", "read", "--raw", "deny", "--op", "github.pull.list",
		"--op", "github.issue.list", "--rps", "2")
	if r.code != 0 || len(h.g.Admin.Ceilings) != 1 {
		t.Fatalf("narrow: %d %s", r.code, r.err)
	}
	got := h.g.Admin.Ceilings[0]
	if got.Access != gen.CeilingAccessRead || got.Raw != gen.CeilingRawDeny || got.Mcp != gen.CeilingMcpRead ||
		!slices.Equal(got.Ops, []string{"github.issue.list", "github.pull.list"}) || got.Rate.Rps != 2 || got.Rate.Burst != 20 ||
		h.g.Admin.IfMatch[0] != etag {
		t.Fatalf("sent %+v with If-Match %q (want %q)", got, h.g.Admin.IfMatch[0], etag)
	}
	if len(h.g.StepUpSummaries) != 0 {
		t.Fatal("narrowing asked for a step-up")
	}
	for name, c := range map[string]struct {
		args []string
		exit int
		want string
	}{
		"nothing to change": {nil, 2, "nothing to change"},
		"an op outside":     {[]string{"--op", "github.repo.delete"}, 2, "not in the connection's ceiling"},
		"negative":          {[]string{"--burst", "-1"}, 2, "negative"},
		"a widening":        {[]string{"--access", "read_write"}, 2, "kelso-broker ceiling apply"},
		"a bad value":       {[]string{"--raw", "maybe"}, 2, ""},
	} {
		r := h.run(append([]string{"connections", "ceiling", "github-org"}, c.args...)...)
		if r.code != c.exit || !strings.Contains(r.err, c.want) {
			t.Errorf("%s: %d %s", name, r.code, r.err)
		}
	}
	if len(h.g.Admin.Ceilings) != 1 {
		t.Fatalf("a refused change was sent: %+v", h.g.Admin.Ceilings)
	}
}

// A connection made from the admin was clipped to the broker's creation cap, which sets files and max_file_bytes:
// lowering another field sends them back as stored, which the gateway takes as no widening.
func TestConnectionsCeilingKeepsFileFields(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withCeiling(h.g)
	files, n := gen.CeilingFilesRead, int64(25<<20)
	h.g.Connections[0].StoredCeiling.Files, h.g.Connections[0].StoredCeiling.MaxFileBytes = &files, &n
	r := h.run("connections", "ceiling", "github-org", "--rps", "2")
	if r.code != 0 || len(h.g.Admin.Ceilings) != 1 {
		t.Fatalf("narrow: %d %s", r.code, r.err)
	}
	if got := h.g.Admin.Ceilings[0]; got.Rate.Rps != 2 || got.Files == nil || *got.Files != files || got.MaxFileBytes == nil ||
		*got.MaxFileBytes != n {
		t.Fatalf("sent %+v", got)
	}
}

func TestBrokersApproveAndRevoke(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	b := newBroker(t, h.g)
	want := sasFor(t, b)
	from := "203.0.113.7"
	pending := gen.Broker{Id: b.target.Broker, Group: "bgr_home", Status: gen.BrokerStatusPending, Assurance: gen.BrokerAssuranceNone,
		IdentityPub: b.target.IdentityPub, SealingPub: b.target.SealingPub, SealingPubSig: b.target.SealingPubSig,
		JoinTokenId: b.target.JoinTokenId, JoinGid: b.target.JoinGid, Sas: want, RegisteredFrom: &from,
		HostClaims: &map[string]string{"hostname": "nas"}}
	h.g.Brokers = []gen.Broker{pending}

	// Refused before any step-up: no string without a terminal, a wrong one, or the gateway's own when it isn't the
	// broker's.
	if r := h.run("brokers", "approve", pending.Id); r.code != 2 || !strings.Contains(r.err, "--sas") {
		t.Fatalf("no sas: %d %s", r.code, r.err)
	}
	if r := h.run("brokers", "approve", pending.Id, "--sas", "AAAAA-BBBBB-CCCCC-DDDDD"); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("wrong sas: %d %s", r.code, r.err)
	}
	other := newBroker(t, h.g)
	h.g.Brokers[0].SealingPub = other.target.SealingPub // the gateway swapped the sealing key
	if r := h.run("brokers", "approve", pending.Id, "--sas", want); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("swapped key: %d %s", r.code, r.err)
	}
	h.g.Brokers[0] = pending
	if len(h.g.StepUpSummaries) != 0 || len(h.g.Admin.Approved) != 0 {
		t.Fatal("a refused approval asked for a step-up")
	}

	// Typed at the terminal, checked, then the step-up binds the same string; the broker is pinned.
	r := h.runTTYIn(strings.ToLower(want)+"\n", "brokers", "approve", pending.Id)
	if r.code != 0 || h.g.Brokers[0].Status != gen.BrokerStatusActive || !slices.Equal(h.g.Admin.Approved, []string{want}) {
		t.Fatalf("approve: %d %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "hostname nas") || !strings.Contains(r.err, "registered from "+from) {
		t.Fatalf("the broker wasn't described: %s", r.err)
	}
	if sr := h.g.StepUpRequests; len(sr) != 1 || sr[0].Route != "/v1/admin/brokers/{broker}/approve" {
		t.Fatalf("step-up %+v", sr)
	}
	if p, ok := h.cfg().Pins[pending.Id]; !ok || p.IdentityPub != pending.IdentityPub || p.JoinTokenID != pending.JoinTokenId {
		t.Fatalf("pin %+v", h.cfg().Pins)
	}
	// Not pending any more.
	if r := h.run("brokers", "approve", pending.Id, "--sas", want); r.code == 0 || !strings.Contains(r.err, "not pending") {
		t.Fatalf("approved twice: %d %s", r.code, r.err)
	}

	// Revoking takes a step-up and drops the pin.
	r = h.run("brokers", "revoke", pending.Id)
	if r.code != 0 || h.g.Brokers[0].Status != gen.BrokerStatusRevoked || !strings.Contains(r.err, "It stays revoked") {
		t.Fatalf("revoke: %d %s", r.code, r.err)
	}
	if sr := h.g.StepUpRequests; len(sr) != 2 || sr[1].Route != "/v1/admin/brokers/{broker}/revoke" || sr[1].Body != nil {
		t.Fatalf("step-up %+v", sr)
	}
	if _, ok := h.cfg().Pins[pending.Id]; ok {
		t.Fatal("the revoked broker is still pinned")
	}
	if r := h.run("brokers", "revoke", "brk_unknown"); r.code != 3 {
		t.Fatalf("unknown: exit %d", r.code)
	}
}
