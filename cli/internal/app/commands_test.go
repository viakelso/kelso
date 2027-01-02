package app

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/sas"
	"viakelso.com/kelso/sdk/go/seal"
)

const conID = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"

func label(s string) *string { return &s }

// withCatalog gives the fake one read op whose input has a field named like a global flag.
func withCatalog(g *fakegw.Gateway) {
	op := gen.CatalogOp{
		Id: "github.issue.get", Title: "Get an issue", Kind: gen.CatalogOpKindRead, Version: 1, Hash: "h", Effects: []string{"read"},
		InputSchema: gen.JSONObject{
			"type": "object", "required": []any{"repo", "number"}, "additionalProperties": false,
			"properties": map[string]any{
				"repo":   map[string]any{"type": "string", "pattern": "^[a-z0-9-]+/[a-z0-9-]+$", "description": "owner/name"},
				"number": map[string]any{"type": "integer", "minimum": 1},
				"state":  map[string]any{"type": "string", "enum": []any{"open", "closed"}},
				"json":   map[string]any{"type": "boolean", "description": "an input field that clashes with --json"},
				"labels": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			},
		},
		OutputSchema: gen.JSONObject{"type": "object"},
	}
	op.Connections = append(op.Connections, struct {
		BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
		Connection          string                          `json:"connection"`
		Label               *string                         `json:"label,omitempty"`
		Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
		ProviderRule        *string                         `json:"provider_rule,omitempty"`
	}{Connection: conID, Label: label("github-org"), Outcome: gen.CatalogOpConnectionsOutcomeAllow})
	g.Catalog = gen.Catalog{Ops: []gen.CatalogOp{op}}
}

func okResult(data any) gen.CallOpResponseObject {
	return gen.CallOp200JSONResponse{Call: "call_1", Status: gen.CallResultStatusOk, Data: data,
		Decision: gen.CallDecision{Outcome: gen.CallDecisionOutcomeAllow, Rules: []string{"r1"}}}
}

func TestOpCommandsComeFromTheCatalog(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	var got gen.CallOpRequestObject
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		got = req
		return okResult(map[string]any{"title": "Bug"})
	}
	r := h.run("github", "issue", "get", "--repo", "acme/api", "--number", "412", "--in-json", "--labels", "a,b", "--json", "--envelope")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if got.Connection != conID || got.Op != "github.issue.get" || got.Params.IdempotencyKey == nil || len(*got.Params.IdempotencyKey) != 32 {
		t.Fatalf("request %+v", got)
	}
	body := *got.Body
	if body["repo"] != "acme/api" || body["number"] != float64(412) || body["json"] != true || len(body["labels"].([]any)) != 2 {
		t.Fatalf("input %v", body)
	}
	if m := r.json(t); m["status"] != "ok" {
		t.Fatalf("%s", r.out)
	}

	// --input supplies the object and flags override it.
	r = h.runIn(`{"repo":"acme/web","number":1}`, "github", "issue", "get", "--input", "-", "--number", "7")
	if r.code != 0 || (*got.Body)["repo"] != "acme/web" || (*got.Body)["number"] != float64(7) {
		t.Fatalf("exit %d %v %s", r.code, *got.Body, r.err)
	}
	// The same op through `kelso call`; the account's label is sent as its connection id.
	if r := h.run("call", "github.issue.get", "--account", "github-org", "--input", `{"repo":"a/b","number":2}`); r.code != 0 || got.Connection != conID {
		t.Fatalf("call: %d %s", r.code, r.err)
	}
	// Op help comes from the schema and needs no call.
	before := len(h.callRequests())
	help := h.run("github", "issue", "get", "--help")
	if help.code != 0 || !strings.Contains(help.out, "--in-json") || !strings.Contains(help.out, "--state open|closed") || len(h.callRequests()) != before {
		t.Fatalf("%d %s", help.code, help.out)
	}
}

func TestInvalidInputIsRefusedBeforeAnyRequest(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(nil) }
	secret := "kelso_pat_" + strings.Repeat("s", 30)
	for _, args := range [][]string{
		{"github", "issue", "get", "--repo", "acme/api"},                             // number missing
		{"github", "issue", "get", "--repo", secret, "--number", "1"},                // pattern; the value must not be echoed
		{"github", "issue", "get", "--repo", "a/b", "--number", "x"},                 // not an integer
		{"github", "issue", "get", "--repo", "a/b", "--number", "1", "--state", "x"}, // enum
		{"github", "issue", "get", "--repo", "a/b", "--number", "1", "--" + secret},  // unknown flag
		{"github", "issue", "get", "--repo", "a/b", "--number", "1", "--json", "--input", "[1]"},
		{"github", "issue", "get", "--input", `{"repo":"a/b","number":1,"extra":true}`},
	} {
		r := h.run(args...)
		if r.code != 2 {
			t.Errorf("%v: exit %d %s", args[3:], r.code, r.err)
		}
		if strings.Contains(r.err, secret) || strings.Contains(r.out, secret) {
			t.Errorf("%v: the value was echoed: %s", args[3:], r.err)
		}
	}
	if n := len(h.callRequests()); n != 0 {
		t.Fatalf("%d calls were sent", n)
	}
	e := h.run("github", "issue", "get", "--repo", "acme/api").errJSON(t)
	if e["code"] != "invalid_input" || e["errors"] == nil {
		t.Fatalf("%v", e)
	}
}

func TestExitCodesFollowTheProblemRegistry(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	var code problem.Code
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		info, _ := problem.Lookup(code)
		return gen.CallOpdefaultApplicationProblemPlusJSONResponse{Body: fakegw.Prob(string(code), info.Status, ""), StatusCode: info.Status}
	}
	for _, c := range problem.Codes() {
		info, _ := problem.Lookup(c)
		if info.Status == 401 {
			continue // the SDK treats 401 as a token problem and retries once with a refresh
		}
		code = c
		r := h.run("call", "github.issue.get", "--account", "github-org", "--input", `{"repo":"a/b","number":1}`)
		if r.code != info.ExitCode {
			t.Errorf("%s: exit %d, want %d (%s)", c, r.code, info.ExitCode, r.err)
		}
		if e := r.errJSON(t); e["code"] != string(c) {
			t.Errorf("%s: printed %v", c, e["code"])
		}
	}
}

func TestHeldCallExitsFiveOrWaits(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		var ar gen.CallOp202JSONResponse
		ar.Status = "approval_required"
		ar.Approval.Id, ar.Approval.Summary, ar.Approval.WaitUrl = apr, "Merge PR #412", "/v1/approvals/"+apr+"/wait"
		return ar
	}
	in := `{"repo":"a/b","number":1}`
	if r := h.run("call", "github.issue.get", "--account", "github-org", "--input", in); r.code != 5 || !strings.Contains(r.out, apr) {
		t.Fatalf("held: exit %d %s", r.code, r.out)
	}
	// An input object can't set CLI flags, whatever its keys: they are unknown input fields, refused before sending.
	if r := h.run("call", "github.issue.get", "--account", "github-org", "--input", `{"repo":"a/b","number":1,"_wait":true,"wait":true,"_json":true}`); r.code != 2 {
		t.Fatalf("--input set a flag: exit %d", r.code)
	}
	cases := []struct {
		status gen.ApprovalStatus
		prob   string
		want   int
	}{
		{gen.ApprovalStatusExecuted, "", 0},
		{gen.ApprovalStatusDenied, "", 4},
		{gen.ApprovalStatusExpired, "", 4},
		{gen.ApprovalStatusFailed, "unknown_outcome", 6},
		{gen.ApprovalStatusFailed, "not_found", 3},
		{gen.ApprovalStatusUnknown, "", 6},
	}
	for _, c := range cases {
		a := approval(apr, "Merge PR #412")
		a.Status = c.status
		w := gen.ApprovalWait{Approval: *a}
		if c.status == gen.ApprovalStatusExecuted {
			w.Result = &gen.CallResult{Call: "call_1", Status: gen.CallResultStatusOk, Data: map[string]any{"merged": true}}
		}
		if c.prob != "" {
			p := fakegw.Prob(c.prob, 409, "")
			w.Problem = &p
		}
		h.g.WaitResult[apr] = w
		if r := h.run("call", "github.issue.get", "--account", "github-org", "--input", in, "--wait"); r.code != c.want {
			t.Errorf("%s/%s: exit %d, want %d: %s", c.status, c.prob, r.code, c.want, r.err)
		}
		if r := h.run("approvals", "wait", apr); r.code != c.want {
			t.Errorf("approvals wait %s: exit %d, want %d", c.status, r.code, c.want)
		}
	}
}

func TestApprovals(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	const a1, a2, a3 = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "apr_cccccccccccccccccccccccccc"
	h.g.Approvals[a1] = approval(a1, "Merge PR #412")
	h.g.Approvals[a2] = approval(a2, "Delete branch")
	done := approval(a3, "Old")
	done.Status = gen.ApprovalStatusExecuted
	h.g.Approvals[a3] = done

	var list []map[string]any
	r := h.run("approvals", "list")
	if err := json.Unmarshal([]byte(r.out), &list); err != nil || len(list) != 2 {
		t.Fatalf("pending list: %v %s", err, r.out)
	}
	if r := h.run("approvals", "list", "--status", "executed", "--fields", "id"); !strings.Contains(r.out, a3) || strings.Contains(r.out, "summary") {
		t.Fatalf("%s", r.out)
	}
	if r := h.run("approvals", "show", a1); r.code != 0 || r.json(t)["summary"] != "Merge PR #412" {
		t.Fatalf("%d %s", r.code, r.out)
	}
	if r := h.run("approvals", "show", "apr_nope"); r.code != 2 {
		t.Fatalf("bad id: exit %d", r.code)
	}
	if r := h.run("approvals", "show", "apr_dddddddddddddddddddddddddd"); r.code != 3 {
		t.Fatalf("missing: exit %d", r.code)
	}

	// approve hands the passkey step to the browser and polls until the gateway records the decision.
	h.tty = true
	h.g.HandoffDecision[a1] = gen.ApprovalDecisionsVerdictApprove
	h.g.HandoffAfter = 3
	r = h.run("approvals", "approve", a1)
	if r.code != 0 || len(r.opened) != 1 || r.opened[0] != h.g.URL()+"/approve/"+a1 {
		t.Fatalf("approve: exit %d opened %v\n%s", r.code, r.opened, r.err)
	}
	if !strings.Contains(r.err, "/approve/"+a1) || !strings.Contains(r.err, "▀") && !strings.Contains(r.err, "█") {
		t.Fatalf("no link or QR code on stderr:\n%s", r.err)
	}
	h.tty = false
	if r := h.run("approvals", "approve", a1); r.code != 4 {
		t.Fatalf("approve a closed approval: exit %d", r.code)
	}
	for _, d := range h.g.Decisions {
		if d.Verdict == gen.ApprovalDecisionInputVerdictApprove {
			t.Fatal("the CLI posted an approval without a passkey")
		}
	}

	// The CLI's device login can't decide through its token (can_decide false), but its user may decide on the
	// passkey page (can_decide_with_passkey): approve opens the page for them. Neither: refused before any page.
	no, yes := false, true
	a4 := "apr_eeeeeeeeeeeeeeeeeeeeeeeeee"
	h.g.Approvals[a4] = approval(a4, "Post the draft")
	h.g.Approvals[a4].CanDecide, h.g.Approvals[a4].CanDecideWithPasskey = &no, &yes
	h.g.HandoffDecision[a4] = gen.ApprovalDecisionsVerdictApprove
	h.g.HandoffAfter = 1
	h.tty = true
	if r := h.run("approvals", "approve", a4); r.code != 0 || len(r.opened) != 1 || r.opened[0] != h.g.URL()+"/approve/"+a4 {
		t.Fatalf("approve from the device login: exit %d opened %v\n%s", r.code, r.opened, r.err)
	}
	a5 := "apr_ffffffffffffffffffffffffff"
	h.g.Approvals[a5] = approval(a5, "Not yours")
	h.g.Approvals[a5].CanDecide, h.g.Approvals[a5].CanDecideWithPasskey = &no, &no
	if r := h.run("approvals", "approve", a5); r.code != 4 || len(r.opened) != 0 || !strings.Contains(r.err, "can't decide") {
		t.Fatalf("approve what the user can't decide: exit %d opened %v\n%s", r.code, r.opened, r.err)
	}
	h.tty = false

	// A handoff that never completes stays pending: exit 5.
	h.g.Approvals[a2] = approval(a2, "Delete branch")
	if r := h.run("approvals", "approve", a2, "--timeout", "1ns"); r.code != 5 {
		t.Fatalf("approve timeout: exit %d %s", r.code, r.err)
	}
	r = h.run("approvals", "deny", a2, "--comment", "wrong repo")
	if r.code != 0 || r.json(t)["status"] != "denied" || *h.g.Decisions[len(h.g.Decisions)-1].Comment != "wrong repo" {
		t.Fatalf("deny: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("approvals", "deny", a2, "--comment", strings.Repeat("x", 501)); r.code != 2 {
		t.Fatalf("long comment: exit %d", r.code)
	}
}

func TestRenameNeedsAStepUp(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 2
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "github", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}}
	r := h.run("connections", "rename", "work", "--label", "work-github")
	if r.code != 0 || r.json(t)["label"] != "work-github" || len(h.g.Renames) != 1 {
		t.Fatalf("rename: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, h.g.URL()+"/step-up/cch_") {
		t.Fatalf("no step-up link:\n%s", r.err)
	}
	if r := h.run("connections", "rename", "work-github"); r.code != 2 {
		t.Fatalf("no --label: exit %d", r.code)
	}
}

func TestCheckShowsHealthAndWhen(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	acct := "octocat"
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "github", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthUnknown, BrokerGroup: "default",
		AccountId: &acct, AccountLabel: &acct}}
	r := h.run("connections", "check", "work")
	if m := r.json(t); r.code != 0 || m["health"] != "ok" || m["account_label"] != "octocat" || m["health_checked_at"] == nil {
		t.Fatalf("check: %d %s %s", r.code, r.out, r.err)
	}
	h.g.Connections[0].AccountId = nil
	r = h.run("connections", "check", "work")
	if m := r.json(t); r.code != 0 || m["health"] != "failing" || m["health_code"] != "change_required" || m["health_checked_at"] == nil {
		t.Fatalf("check --json: %d %s %s", r.code, r.out, r.err)
	}
}

// The health beside a check of the MCP server's slot or a stream's is another credential's: the command says so, and what
// the check found.
func TestCheckOfAnotherSlot(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Connections = []gen.Connection{{Id: conID, Label: "notes", Connector: "notion", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopePersonal, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}}
	code := "change_required"
	for want, sc := range map[string]gen.ConnectionSlotCheck{
		"isn't known from this check":     {State: gen.ConnectionSlotCheckStateStored},
		"the service accepted":            {State: gen.ConnectionSlotCheckStateAccepted},
		"can't be used (change_required)": {State: gen.ConnectionSlotCheckStateUnusable, Code: &code},
		"the broker could not be reached": {State: gen.ConnectionSlotCheckStateOffline},
	} {
		sc.Slot = "mcp"
		h.g.SlotCheck = &sc
		if r := h.run("connections", "check", "notes", "--slot", "mcp"); r.code != 0 || !strings.Contains(r.err, want) ||
			!strings.Contains(r.err, "connection's own credential") {
			t.Errorf("%s: %d\n%s\n%s", sc.State, r.code, r.out, r.err)
		}
	}
	if r := h.run("connections", "check", "notes"); r.code != 0 || strings.Contains(r.err, "slot") {
		t.Errorf("another check: %d\n%s", r.code, r.err)
	}
}

// A Mattermost system admin's token is a warning on stderr from connections list, show and check; the
// command still succeeds and stdout carries the result alone.
func TestConnectionsWarnAboutAnAdminToken(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	acct, yes := "alex", true
	h.g.Connections = []gen.Connection{{Id: conID, Label: "chat", Connector: "mattermost", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopePersonal, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
		AccountId: &acct, AccountLabel: &acct, AccountAdmin: &yes}}
	for _, args := range [][]string{{"connections", "list"}, {"connections", "show", "chat"}, {"connections", "check", "chat"}} {
		r := h.run(args...)
		if r.code != 0 || !strings.Contains(r.err, "warning: chat: the token's account (alex) is a mattermost administrator") ||
			strings.Contains(r.out, "warning") {
			t.Fatalf("%v: %d\n%s\n%s", args, r.code, r.out, r.err)
		}
	}
	h.g.Connections[0].AccountAdmin = nil
	server := "chat.example.org" // the account's name alone doesn't say whose it is
	h.g.Connections[0].AccountHost = &server
	for _, args := range [][]string{{"connections", "list"}, {"connections", "show", "chat"}, {"connections", "check", "chat"}} {
		if r := h.run(args...); r.code != 0 || !strings.Contains(r.out, server) {
			t.Errorf("%v doesn't show the account's server: %d\n%s", args, r.code, r.out)
		}
	}
	if r := h.run("connections", "list"); r.code != 0 || strings.Contains(r.err, "warning") {
		t.Fatalf("not an admin: %s", r.err)
	}
}

// Somebody reads why whole histories are closed on a connection before they try, including where this account is unsupported.
func TestConnectionsShowSaysWhatHistoryNeeds(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	for reason, detail := range map[string]string{
		"own_app_not_enabled":  "whoever runs kelso can open it",
		"broker_state_unknown": "kelso doesn't know it yet; check whether its broker is connected",
		"app_not_verified":     "the app behind this connection isn't known",
		"not_supported":        "this connector cannot read whole histories",
	} {
		h.g.Connections = []gen.Connection{{Id: conID, Label: "team-slack", Connector: "slack", Status: gen.ConnectionStatusActive,
			Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
			Abilities: &gen.ConnectionAbilities{History: &gen.ConnectionAbility{Possible: reason != "not_supported", Reason: &reason, Detail: &detail}}}}
		r := h.run("connections", "show", "team-slack")
		if r.code != 0 || !strings.Contains(r.err, "team-slack: whole histories can't be read here: "+detail+".") {
			t.Errorf("%s: %d %s", reason, r.code, r.err)
		}
		if r := h.run("connections", "show", "team-slack", "--json"); r.code != 0 || !strings.Contains(r.out, reason) {
			t.Errorf("%s: %d %s", reason, r.code, r.out)
		}
	}
}

// What a service's rule about AI agents takes away, whose rule it is and the next step are said before an agent runs into it.
func TestConnectionsShowSaysWhatAgentsLose(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	next := "An admin has to sign in (kelso connections oauth mail)."
	agents := &gen.ConnectionAgents{Provider: "Demo", Url: "https://demo.example/terms", Way: gen.ConnectionAgentsWayApi, Watches: []string{"demo.mail.received"},
		RawRequests: true, Detail: "From 2027-02-01 on, Demo lets AI agents in only by its MCP servers.", NextStep: &next}
	agents.ApiOnly = append(agents.ApiOnly, struct {
		Op    string `json:"op"`
		Title string `json:"title"`
	}{"demo.file.get", "Get a file"})
	h.g.Connections = []gen.Connection{{Id: conID, Label: "mail", Connector: "google", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
		Abilities: &gen.ConnectionAbilities{Agents: agents}}}
	r := h.run("connections", "show", "mail")
	for _, want := range []string{agents.Detail, "From then on agents can't use here what kelso has only by the API: demo.file.get, the watch demo.mail.received, raw requests.", next} {
		if r.code != 0 || !strings.Contains(r.err, want) {
			t.Errorf("%q isn't in %d %s", want, r.code, r.err)
		}
	}
}

// A shared connection holding a person's token that the workspace doesn't allow (person_token_shared) is named on
// stderr by connections list, show and check, with the ways out; the workspace setting is shown and changed (the
// change with a step-up bound to the request).
func TestConnectionsAndWorkspaceSettingsForASharedPersonToken(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	acct, yes := "alex", true
	h.g.Connections = []gen.Connection{{Id: conID, Label: "team-slack", Connector: "slack", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
		AccountId: &acct, AccountLabel: &acct, PersonTokenShared: &yes}}
	for _, args := range [][]string{{"connections", "list"}, {"connections", "show", "team-slack"}, {"connections", "check", "team-slack"}} {
		r := h.run(args...)
		if r.code != 0 || !strings.Contains(r.err, "refused: team-slack: this shared connection holds a person's token") ||
			!strings.Contains(r.err, "kelso workspace set --shared-person-accounts true") || strings.Contains(r.out, "refused") {
			t.Fatalf("%v: %d\n%s\n%s", args, r.code, r.out, r.err)
		}
	}
	if r := h.run("workspace", "settings", "--json"); r.code != 0 || r.json(t)["shared_person_accounts"] != false {
		t.Fatalf("settings: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("workspace", "set", "--shared-person-accounts", "true", "--json"); r.code != 0 || r.json(t)["shared_person_accounts"] != true ||
		!h.g.SharedPersonAccounts {
		t.Fatalf("set: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("workspace", "set", "--shared-person-accounts", "maybe"); r.code == 0 {
		t.Fatalf("set maybe: %d %s", r.code, r.err)
	}
	h.g.Connections[0].PersonTokenShared = nil
	if r := h.run("connections", "list"); r.code != 0 || strings.Contains(r.err, "refused") {
		t.Fatalf("allowed: %s", r.err)
	}
}

// A connection the user sees by their role but can't use (no_access) is listed and named as such, and is no account a
// call could go to.
func TestConnectionsSeenByRoleOnly(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	yes := true
	con := func(id, label string, noAccess *bool) gen.Connection {
		return gen.Connection{Id: id, Label: label, Connector: "slack", Status: gen.ConnectionStatusActive, Origin: gen.ConnectionOriginTunnel,
			Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default", NoAccess: noAccess}
	}
	h.g.Connections = []gen.Connection{con(conID, "open", nil), con("con_zzzzzzzzzzzzzzzzzzzzzzzzzz", "payroll", &yes)}
	r := h.run("connections", "list")
	if r.code != 0 || !strings.Contains(r.out, "payroll") || !strings.Contains(r.err, "payroll: you see this connection by your role, but can't use it") ||
		strings.Contains(r.err, "open:") {
		t.Fatalf("list: %d\n%s\n%s", r.code, r.out, r.err)
	}
	if r := h.run("account", "list"); r.code != 0 || !strings.Contains(r.out, "open") || strings.Contains(r.out, "payroll") {
		t.Fatalf("accounts: %d\n%s\n%s", r.code, r.out, r.err)
	}
}

// Brokers and groups: list them, name a broker, move it with its connections, and change a group, each with a
// step-up bound to the exact request.
func TestBrokersRenameMoveAndGroupSet(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	brk := "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h.g.Groups = []gen.BrokerGroup{{Id: "bgr_default", Name: "default", RequiredAssurance: gen.BrokerGroupRequiredAssuranceNone},
		{Id: "bgr_corp", Name: "corp-vpn", RequiredAssurance: gen.BrokerGroupRequiredAssuranceNone}}
	h.g.Brokers = []gen.Broker{{Id: brk, Group: "bgr_default", Status: gen.BrokerStatusActive, Assurance: gen.BrokerAssuranceNone}}
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "github", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "bgr_default", Broker: &brk}}

	if r := h.run("brokers", "list"); r.code != 0 || !strings.Contains(r.out, brk) {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("brokers", "groups"); r.code != 0 || !strings.Contains(r.out, "corp-vpn") {
		t.Fatalf("groups: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("brokers", "rename", brk, "office-nas"); r.code != 0 || r.json(t)["name"] != "office-nas" {
		t.Fatalf("rename: %d %s %s", r.code, r.out, r.err)
	}
	r := h.run("brokers", "move", brk, "corp-vpn")
	m := r.json(t)
	if r.code != 0 || m["from"] != "bgr_default" || fmt.Sprint(m["connections"]) != "["+conID+"]" {
		t.Fatalf("move: %d %s %s", r.code, r.out, r.err)
	}
	if h.g.Connections[0].BrokerGroup != "bgr_corp" || !strings.Contains(r.err, "1 connection(s) moved with the broker") {
		t.Fatalf("move: connection group %s; stderr %s", h.g.Connections[0].BrokerGroup, r.err)
	}
	r = h.run("brokers", "group-set", "corp-vpn", "--label", "network=corp", "--label", "region=eu", "--assurance", "self-reported")
	if m := r.json(t); r.code != 0 || m["required_assurance"] != "self-reported" || fmt.Sprint(m["labels"]) != "map[network:corp region:eu]" {
		t.Fatalf("group-set: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("brokers", "join-token", "corp-vpn"); r.code != 0 {
		t.Fatalf("join-token by name: %d %s", r.code, r.err)
	}
	sent := len(h.g.StepUpRequests)
	for _, args := range [][]string{{"join-token", "nowhere"}, {"move", brk, "nowhere"}, {"group-set", "nowhere", "--name", "x"}} {
		if r := h.run(append([]string{"brokers"}, args...)...); r.code != 2 || !strings.Contains(r.err, "no broker group is named nowhere") ||
			len(h.g.StepUpRequests) != sent {
			t.Fatalf("%v: %d %s", args, r.code, r.err)
		}
	}
	if r := h.run("brokers", "group-set", "corp-vpn"); r.code == 0 || !strings.Contains(r.err, "nothing to change") {
		t.Fatalf("group-set without changes: %d %s", r.code, r.err)
	}
	if r := h.run("brokers", "group-set", "corp-vpn", "--label", "network"); r.code == 0 || !strings.Contains(r.err, "key=value") {
		t.Fatalf("bad label: %d %s", r.code, r.err)
	}
}

func TestAdoptNeedsAStepUp(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 2
	h.g.Connections = []gen.Connection{{Id: conID, Label: "local-1", Connector: "github", Status: gen.ConnectionStatusPending,
		Origin: gen.ConnectionOriginLocal, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}}
	// Until the broker has reported the record, there is none to adopt (the adoption names it).
	if r := h.run("connections", "adopt", conID, "--label", "github-org", "--scope", "shared"); r.code == 0 || len(h.g.Adopts) != 0 {
		t.Fatalf("adopted with no record shown: %d %s", r.code, r.err)
	}
	h.g.Connections[0].RecordDigest = new(recordShown)
	r := h.run("connections", "adopt", conID, "--label", "github-org", "--scope", "shared", "--shortcut", "approve-writes")
	if r.code != 0 || r.json(t)["label"] != "github-org" || len(h.g.Adopts) != 1 || h.g.Adopts[0].Record != recordShown {
		t.Fatalf("adopt: %d %s %s %+v", r.code, r.out, r.err, h.g.Adopts)
	}
	if !strings.Contains(r.err, h.g.URL()+"/step-up/cch_") {
		t.Fatalf("no step-up link:\n%s", r.err)
	}
	if r := h.run("connections", "adopt", conID, "--label", "x", "--scope", "personal", "--shortcut", "read-only"); r.code != 2 {
		t.Fatalf("personal without owner: exit %d", r.code)
	}
	if r := h.run("connections", "adopt", conID, "--label", "x", "--scope", "everyone", "--shortcut", "read-only"); r.code != 2 {
		t.Fatalf("bad scope: exit %d", r.code)
	}
	if r := h.run("connections", "list"); r.code != 0 || !strings.Contains(r.out, conID) {
		t.Fatalf("list: %d %s", r.code, r.out)
	}
	if r := h.run("connections", "show", "nope"); r.code != 3 {
		t.Fatalf("show missing: %d", r.code)
	}
}

// broker is a broker identity whose seal target verifies, with its real sealing key so tests can open what the CLI
// sealed.
type broker struct {
	id      ed25519.PrivateKey
	sealing *ecdh.PrivateKey
	target  gen.SealTarget
}

// newBroker is a broker that joined g under its current gateway identity.
func newBroker(t *testing.T, g *fakegw.Gateway) broker {
	t.Helper()
	_, id, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealing, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return brokerWith(id, sealing, g.GID())
}

// sealDestination is where the test connection goes.
var sealDestination = []string{"connector github 1", "fence default https://api.github.com/", "fence oauth https://github.com/login/oauth/access_token",
	"files default https://uploads.github.com/"}

func brokerWith(id ed25519.PrivateKey, sealing *ecdh.PrivateKey, joinGID []byte) broker {
	b64 := base64.RawURLEncoding.EncodeToString
	pub := id.Public().(ed25519.PublicKey)
	sealPub := sealing.PublicKey().Bytes()
	return broker{id: id, sealing: sealing, target: gen.SealTarget{
		Broker: seal.BrokerID(pub), Connection: conID, Destination: slices.Clone(sealDestination), Workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", JoinTokenId: "join_1",
		JoinGid:     b64(joinGID),
		IdentityPub: b64(pub), SealingPub: b64(sealPub), SealingPubSig: b64(ed25519.Sign(id, sas.SealingKeyMessage(sealPub))),
		Suite: seal.Suite,
	}}
}

// sasFor is the string `kelso-broker join` printed for b: over its keys, the gateway identity it joined under and
// the join token id (never the TLS key).
func sasFor(t *testing.T, b broker) string {
	t.Helper()
	gid, _ := base64.RawURLEncoding.DecodeString(b.target.JoinGid)
	idPub, _ := base64.RawURLEncoding.DecodeString(b.target.IdentityPub)
	s, err := sas.Derive(idPub, b.sealing.PublicKey().Bytes(), gid, b.target.JoinTokenId)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func withConnection(g *fakegw.Gateway) {
	g.Connections = []gen.Connection{{Id: conID, Label: "github-org", Connector: "github", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginLocal, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
		RecordDigest: new(recordShown)}}
}

// recordShown is the record_digest of withConnection's connection, which an adoption names.
const recordShown = "4f1c0d5e9a"

func TestCredentialPutSealsToThePinnedBroker(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	want := sasFor(t, b)
	secret := canary.New("credential")

	// No SAS and no pin: refused without reading the secret.
	if r := h.runIn(secret, "connections", "credential", "github-org"); r.code != 4 || r.errJSON(t)["code"] != "broker_unpinned" {
		t.Fatalf("unpinned: %d %s", r.code, r.err)
	}
	// A wrong SAS: refused.
	if r := h.runIn(secret, "connections", "credential", "github-org", "--sas", "AAAAA-BBBBB-CCCCC-DDDDD"); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("wrong sas: %d %s", r.code, r.err)
	}
	// The app slot takes the OAuth app's client id; a client id goes with the app slot only.
	if r := h.runIn(secret, "connections", "credential", "github-org", "--slot", "app", "--sas", want); r.code != 2 {
		t.Fatalf("app slot without --client-id: %d %s", r.code, r.err)
	}
	if r := h.runIn(secret, "connections", "credential", "github-org", "--client-id", "Iv1.x", "--sas", want); r.code != 2 {
		t.Fatalf("--client-id without the app slot: %d %s %s", r.code, r.out, r.err)
	}
	// The gateway answers with a target for another connection on the same broker: refused (by label and by id).
	h.g.SealTarget.Connection = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, name := range []string{"github-org", conID} {
		if r := h.runIn(secret, "connections", "credential", name, "--sas", want); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
			t.Fatalf("other connection (%s): %d %s", name, r.code, r.err)
		}
	}
	h.g.SealTarget = b.target
	if len(h.g.Puts) != 0 {
		t.Fatal("a credential was sent after a refusal")
	}
	// The right SAS, typed in any case and spacing.
	r := h.runIn(secret+"\n", "connections", "credential", "github-org", "--sas", strings.ToLower(strings.ReplaceAll(want, "-", " ")))
	if r.code != 0 || len(h.g.Puts) != 1 {
		t.Fatalf("put: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, conID) || !strings.Contains(r.err, b.target.Broker) {
		t.Fatalf("the step-up summary does not name the connection id and broker:\n%s", r.err)
	}
	if !strings.Contains(r.err, "sends this credential only to https://api.github.com/, and also sends it to https://uploads.github.com/ for files.") {
		t.Fatalf("the server isn't shown:\n%s", r.err)
	}
	put := h.g.Puts[0]
	if put.Broker != b.target.Broker || put.Slot != "default" || put.Op != "put" {
		t.Fatalf("%+v", put)
	}
	// The broker opens it with its key under exactly this workspace, broker, connection and slot.
	blob, err := base64.RawURLEncoding.DecodeString(put.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := base64.RawURLEncoding.DecodeString(put.Number)
	pt, err := hpke.OpenEntry(b.sealing, number, b.target.Workspace, b.target.Broker, conID, "default", sealDestination, blob)
	if err != nil || string(pt) != secret {
		t.Fatalf("open: %v", err)
	}
	if _, err := hpke.OpenEntry(b.sealing, number, b.target.Workspace, b.target.Broker, "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", "default", sealDestination, blob); err == nil {
		t.Fatal("opens under another connection")
	}
	for _, req := range h.g.Requests() {
		if canary.Contains(req.Body) {
			t.Fatal("the credential reached the gateway in the clear")
		}
	}
	cfg, _ := config.Store{Dir: h.dir}.Load()
	if p, ok := cfg.Pins[b.target.Broker]; !ok || p.IdentityPub != b.target.IdentityPub {
		t.Fatalf("pin not saved: %+v", cfg.Pins)
	}
	// Pinned: a rotation needs no SAS.
	if r := h.runIn(canary.New("rotated"), "connections", "credential", "github-org", "--rotate"); r.code != 0 || h.g.Puts[1].Op != "rotate" {
		t.Fatalf("rotate: %d %s", r.code, r.err)
	}
	// The OAuth app: the client id is sealed together with the secret (an app-credential), for slot app.
	appSecret := canary.ClientSecret("cli")
	if r := h.runIn(appSecret, "connections", "credential", "github-org", "--slot", "app", "--client-id", "Iv1.cli"); r.code != 0 {
		t.Fatalf("app put: %d %s", r.code, r.err)
	}
	appPut := h.g.Puts[2]
	blob, _ = base64.RawURLEncoding.DecodeString(appPut.Sealed)
	number, _ = base64.RawURLEncoding.DecodeString(appPut.Number)
	pt, err = hpke.OpenEntry(b.sealing, number, b.target.Workspace, b.target.Broker, conID, "app", sealDestination, blob)
	if err != nil || appPut.Slot != "app" {
		t.Fatalf("app blob: %v %+v", err, appPut)
	}
	if a, err := brokerlocal.DecodeAppCredential(pt); err != nil || a.ClientID != "Iv1.cli" || string(a.Secret) != appSecret {
		t.Fatalf("app credential: %+v %v", a, err)
	}
	// The client of the MCP servers' own sign-in is sealed for its own slot: the broker opens it nowhere else.
	if r := h.runIn(appSecret, "connections", "credential", "github-org", "--slot", "mcp_app", "--client-id", "Iv1.mcp"); r.code != 0 {
		t.Fatalf("mcp_app put: %d %s", r.code, r.err)
	}
	blob, _ = base64.RawURLEncoding.DecodeString(h.g.Puts[3].Sealed)
	number, _ = base64.RawURLEncoding.DecodeString(h.g.Puts[3].Number)
	pt, err = hpke.OpenEntry(b.sealing, number, b.target.Workspace, b.target.Broker, conID, "mcp_app", sealDestination, blob)
	if err != nil {
		t.Fatalf("mcp_app blob: %v", err)
	}
	if a, err := brokerlocal.DecodeAppCredential(pt); err != nil || a.ClientID != "Iv1.mcp" {
		t.Fatalf("mcp_app credential: %+v %v", a.ClientID, err)
	}
	// The broker's own identity key signs a new sealing key the gateway substituted: the signature is valid, the id
	// is the same, but the pin refuses it.
	other, _ := hpke.GenerateKey()
	h.g.SealTarget = brokerWith(b.id, other, h.g.GID()).target
	if r := h.runIn(canary.New("x"), "connections", "credential", "github-org"); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("re-signed sealing key: %d %s", r.code, r.err)
	}
	if len(h.g.Puts) != 4 {
		t.Fatal("sent to a substituted sealing key")
	}
}

// A credential whose number ended is sealed again and confirmed again, without typing it again, and only once: what ends it a
// second time isn't time.
func TestCredentialPutAfterItsNumberEnded(t *testing.T) {
	for ended, want := range map[int]struct{ code, puts, confirmed int }{1: {0, 1, 2}, 2: {4, 0, 2}} {
		h := newHarness(t)
		h.loginAdmin()
		withConnection(h.g)
		b := newBroker(t, h.g)
		h.g.SealTarget, h.g.EntriesEnded = b.target, ended
		before := len(h.g.StepUpSummaries)
		r := h.putWith(sasFor(t, b))
		if r.code != want.code || len(h.g.Puts) != want.puts || len(h.g.StepUpSummaries)-before != want.confirmed {
			t.Errorf("ended %d times: exit %d, %d stored, %d confirmations: %s", ended, r.code, len(h.g.Puts), len(h.g.StepUpSummaries)-before, r.err)
		}
		if !strings.Contains(r.err, "took too long, or something changed") {
			t.Errorf("the person isn't told: %s", r.err)
		}
	}
}

// The target is fetched again after the typing. One that goes elsewhere then gets nothing.
func TestCredentialPutWhenTheServerChangesMeanwhile(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	h.g.OnSealTarget = func(t *gen.SealTarget) {
		t.Destination = slices.Clone(sealDestination)
		t.Destination[1] = "fence default https://git.example.org/"
	}
	if r := h.putWith(sasFor(t, b)); r.code != 4 || len(h.g.Puts) != 0 || !strings.Contains(r.err, "changed since it was shown") {
		t.Errorf("exit %d, %d stored: %s", r.code, len(h.g.Puts), r.err)
	}
}

func TestCredentialPutAsksForTheSASOnATerminal(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	want := sasFor(t, b)
	secret := canary.New("typed")

	var out, errb strings.Builder
	env := h.env()
	code := Run(t.Context(), Env{
		Args: []string{"connections", "credential", conID}, Stdin: strings.NewReader(want + "\n"), Stdout: &out, Stderr: &errb, StdinTTY: true,
		Getenv: func(k string) string { return env[k] }, HTTPClient: h.g.Client(),
		Sleep:      func(_ context.Context, _ time.Duration) error { return nil },
		ReadSecret: func(context.Context, string) ([]byte, error) { return []byte(secret), nil },
	})
	if code != 0 || len(h.g.Puts) != 1 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if strings.Contains(errb.String(), want) {
		t.Fatal("the CLI showed its own SAS; the operator must compare it with the broker's")
	}
	if canary.Contains([]byte(out.String() + errb.String())) {
		t.Fatal("the credential reached the output")
	}
}

// A pinned broker joined again: the same keys, a new join token and so a new short code. The command asks for that code and
// goes on, without a person revoking the broker to get rid of the pin.
func TestCredentialPutToABrokerThatJoinedAgain(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	old := sasFor(t, b)
	if r := h.putWith(old); r.code != 0 {
		t.Fatalf("first put: %d %s", r.code, r.err)
	}
	b.target.JoinTokenId = "join_2"
	h.g.SealTarget = b.target
	if r := h.putWith(""); r.code != 4 || r.errJSON(t)["code"] != "broker_unpinned" || !strings.Contains(r.err, "joined again") || !strings.Contains(r.err, "--sas") {
		t.Errorf("without a code: %d %s", r.code, r.err)
	}
	if r := h.putWith(old); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Errorf("with the code of the first join: %d %s", r.code, r.err)
	}
	if len(h.g.Puts) != 1 || h.cfg().Pins[b.target.Broker].JoinTokenID != "join_1" {
		t.Fatalf("%d credentials sent, pin %+v", len(h.g.Puts), h.cfg().Pins)
	}

	// On a terminal it asks.
	var out, errb strings.Builder
	env := h.env()
	if code := Run(t.Context(), Env{
		Args: []string{"connections", "credential", conID}, Stdin: strings.NewReader(sasFor(t, b) + "\n"), Stdout: &out, Stderr: &errb, StdinTTY: true,
		Getenv: func(k string) string { return env[k] }, HTTPClient: h.g.Client(),
		Sleep:      func(context.Context, time.Duration) error { return nil },
		ReadSecret: func(context.Context, string) ([]byte, error) { return []byte(canary.New("typed")), nil },
	}); code != 0 || !strings.Contains(errb.String(), "joined again") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if p := h.cfg().Pins[b.target.Broker]; p.JoinTokenID != "join_2" {
		t.Errorf("pin %+v", p)
	}
	if r := h.putWith(""); r.code != 0 {
		t.Errorf("with the new pin: %d %s", r.code, r.err)
	}

	// Joined once more, with --sas.
	b.target.JoinTokenId = "join_3"
	h.g.SealTarget = b.target
	if r := h.putWith(sasFor(t, b)); r.code != 0 || h.cfg().Pins[b.target.Broker].JoinTokenID != "join_3" {
		t.Errorf("with --sas: %d %s %+v", r.code, r.err, h.cfg().Pins)
	}
}

func TestPolicyTestAndExplain(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.yaml")
	fx := filepath.Join(dir, "fixtures.yaml")
	if err := os.WriteFile(pol, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx, []byte("- name: merge asks\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.g.TestResult = gen.PolicyTestResult{Replayed: 40, Changed: []struct {
		After      string    `json:"after"`
		Before     string    `json:"before"`
		Connection *string   `json:"connection,omitempty"`
		Op         *string   `json:"op,omitempty"`
		Rules      *[]string `json:"rules,omitempty"`
		Seq        int       `json:"seq"`
	}{{Before: "allow", After: "ask", Seq: 9, Op: label("github.pull.merge")}}}
	r := h.run("policy", "test", pol, "--since", "72h", "--fixtures", fx)
	if r.code != 0 || r.json(t)["replayed"] != float64(40) {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	sent := h.g.Tests[0]
	if sent.Source != "rules: []\n" || *sent.Since != "72h" || *sent.Fixtures != "- name: merge asks\n" {
		t.Fatalf("%+v", sent)
	}
	h.g.TestResult.Fixtures = &[]gen.PolicyFixtureResult{{Name: "merge asks", Passed: false, Message: label("got allow")}}
	if r := h.run("policy", "test", pol); r.code != 1 {
		t.Fatalf("failed fixture: exit %d", r.code)
	}
	if r := h.run("policy", "test", filepath.Join(dir, "missing.yaml")); r.code != 2 {
		t.Fatalf("missing file: exit %d", r.code)
	}
	if r := h.run("policy", "test", pol, "--since", "a week"); r.code != 2 {
		t.Fatalf("bad since: exit %d", r.code)
	}

	h.g.Explanation = gen.Explanation{Outcome: gen.ExplanationOutcomeAsk, Rules: []string{"writes-ask"}}
	r = h.run("policy", "explain", "-c", "github-org", "--op", "github.pull.merge", "--input", `{"repo":"a/b"}`, "--draft", pol)
	if r.code != 0 || r.json(t)["outcome"] != "ask" {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	ex := h.g.Explains[0]
	if ex.Connection != "github-org" || ex.Op != "github.pull.merge" || (*ex.Input)["repo"] != "a/b" || *ex.Source != "rules: []\n" {
		t.Fatalf("%+v", ex)
	}
	if r := h.run("policy", "explain", "--op", "x"); r.code != 2 {
		t.Fatalf("missing --connection: exit %d", r.code)
	}
	if r := h.run("policy", "explain", "-c", "x", "--op", "y", "--input", "[1]"); r.code != 2 {
		t.Fatalf("non-object input: exit %d", r.code)
	}
}

func TestStepUpOutcomes(t *testing.T) {
	adopt := []string{"connections", "adopt", conID, "--label", "github-org", "--scope", "shared", "--shortcut", "approve-writes"}
	for _, tc := range []struct {
		name  string
		setup func(g *fakegw.Gateway)
		hint  string
		exit  int // 0: any failure
	}{
		{"expired", func(g *fakegw.Gateway) { g.StepUpOutcome = "expired" }, "run the command again", 0},
		{"consumed", func(g *fakegw.Gateway) { g.StepUpOutcome = "consumed" }, "run the command again", 0},
		{"denied", func(g *fakegw.Gateway) { g.StepUpOutcome = "denied" }, "denied in the browser", 4},
		{"no route", func(g *fakegw.Gateway) { g.NoStepUpRoute = true }, "web admin", 0},
		{"another challenge", func(g *fakegw.Gateway) { g.StepUpChallengeOverride = "cch_00000000000000000000000099" }, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.loginAdmin()
			withConnection(h.g)
			tc.setup(h.g)
			r := h.run(adopt...)
			if r.code == 0 || len(h.g.Adopts) != 0 {
				t.Fatalf("exit %d: adopted without a valid step-up", r.code)
			}
			if tc.hint != "" && !strings.Contains(r.err, tc.hint) {
				t.Fatalf("%s", r.err)
			}
			if tc.exit != 0 && r.code != tc.exit {
				t.Fatalf("exit %d, want %d: %s", r.code, tc.exit, r.err)
			}
		})
	}
	// The summary is cut to 500 characters, never inside a character.
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	long := strings.Repeat("é", 600)
	h.run("connections", "adopt", conID, "--label", long, "--scope", "shared", "--shortcut", "read-only")
	if len(h.g.StepUpSummaries) != 1 {
		t.Fatal("no step-up was asked for")
	}
	// The challenge is bound to the request object; the fake, like the gateway, recomputes its hash.
	if sr := h.g.StepUpRequests[0]; sr.Method != "POST" || sr.Route != "/v1/admin/connections/{connection}/adopt" ||
		sr.Params == nil || (*sr.Params)["connection"] != conID || sr.Body == nil {
		t.Fatalf("step-up request %+v", sr)
	}
	sum := h.g.StepUpSummaries[0]
	if !utf8.ValidString(sum) || utf8.RuneCountInString(sum) != 500 {
		t.Fatalf("summary of %d bytes, %d characters, valid %v", len(sum), utf8.RuneCountInString(sum), utf8.ValidString(sum))
	}
}

// TestStepUpNeedsTheTopLevel: without kelso login --admin the CLI doesn't ask for a passkey the gateway would then
// refuse to use: the device holds no admin scope.
func TestStepUpNeedsTheTopLevel(t *testing.T) {
	h := newHarness(t)
	h.login()
	withConnection(h.g)
	r := h.run("connections", "adopt", conID, "--label", "github-org", "--scope", "shared", "--shortcut", "approve-writes")
	if r.code != 4 || r.errJSON(t)["code"] != "insufficient_scope" || !strings.Contains(r.err, "kelso login --admin") ||
		len(h.g.StepUpSummaries) != 0 || len(h.g.Adopts) != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

// TestApproveCountsOnlyTheCallersDecision: another approver's decision on a quorum rule is not "your approval".
func TestApproveCountsOnlyTheCallersDecision(t *testing.T) {
	const id = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		by   string
		note string
	}{{"usr_someoneelse0000000000000000", "no decision yet"}, {"dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", "your approval is recorded"}} {
		h := newHarness(t)
		h.login()
		h.g.Approvals[id] = approval(id, "Merge PR #412")
		first := true
		h.g.OnGetApproval = func(a *gen.Approval) {
			if first { // the CLI's first look sees no decision yet
				first = false
				return
			}
			d := []struct {
				ActingUser     *gen.ActingUser              `json:"acting_user,omitempty"`
				At             gen.Time                     `json:"at"`
				By             string                       `json:"by"`
				Comment        *string                      `json:"comment,omitempty"`
				Level          *gen.Level                   `json:"level,omitempty"`
				ServiceAnswers *gen.ServiceQuestionAnswers  `json:"service_answers,omitempty"`
				Verdict        gen.ApprovalDecisionsVerdict `json:"verdict"`
				ViaApp         *string                      `json:"via_app,omitempty"`
			}{{At: time.Now(), By: tc.by, Verdict: gen.ApprovalDecisionsVerdictApprove}}
			a.Decisions = &d
		}
		r := h.run("approvals", "approve", id, "--timeout", "1ns")
		if r.code != 5 || !strings.Contains(r.err, tc.note) {
			t.Errorf("%s: exit %d %s", tc.by, r.code, r.err)
		}
	}
}

// TestPolicyShowListsWarnings: the active version is shown with the rules a save would now refuse.
func TestPolicyShowListsWarnings(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	src := "version: 1\nrules: []\n"
	w := []string{"rules[0].when: matchesTarget(\"repo\"): a value is not in canonical form"}
	h.g.Policy.Versions = []gen.PolicyVersion{{Version: 1, Active: true, Author: "usr_a", Hash: "h1", Source: &src, Warnings: &w}}
	h.tty = true
	r := h.run("policy", "show")
	h.tty = false
	if r.code != 0 || r.out != src || !strings.Contains(r.err, "warning: rules[0].when") || !strings.Contains(r.err, "version 1") {
		t.Fatalf("exit %d: %q %q", r.code, r.out, r.err)
	}
	if r := h.run("policy", "show", "--json"); r.code != 0 || !strings.Contains(r.out, `"warnings"`) {
		t.Fatalf("json: %d %s", r.code, r.out)
	}
}

// A provider's site is created with the step-up; a self-hosted host goes to an owner's confirmation (28) without
// the step-up.
func TestCreateConnectionWithAHost(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 2
	addAtlassian(h.g, "bgr_home")

	r := h.run("connections", "create", "--group", "bgr_home", "--connector", "atlassian", "--config", "host=acme.atlassian.net", "--label", "work-jira")
	if r.code != 0 || len(h.g.Creates) != 1 || (*h.g.Creates[0].Config)["host"] != "acme.atlassian.net" {
		t.Fatalf("create: %d %s %s", r.code, r.out, r.err)
	}
	if sr := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]; sr.Route != "/v1/admin/connections" ||
		!strings.Contains(h.g.StepUpSummaries[len(h.g.StepUpSummaries)-1], "host acme.atlassian.net") {
		t.Fatalf("step-up %+v %q", sr, h.g.StepUpSummaries)
	}
	h.g.Connectors.BrokerGroups = append(h.g.Connectors.BrokerGroups, struct {
		ConfirmationRequired bool   `json:"confirmation_required"`
		Id                   string `json:"id"`
		Name                 string `json:"name"`
	}{Id: "bgr_home", Name: "home"})
	if r := h.run("connections", "create", "--group", "home", "--connector", "github", "--label", "by-name"); r.code != 0 ||
		h.g.Creates[len(h.g.Creates)-1].BrokerGroup != "bgr_home" {
		t.Fatalf("a group by its name: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("connections", "create", "--group", "away", "--connector", "github", "--label", "gh"); r.code != 2 ||
		!strings.Contains(r.err, "no broker group is named away") {
		t.Fatalf("an unknown group: %d %s", r.code, r.err)
	}
	steps := len(h.g.StepUpRequests)
	r = h.run("connections", "create", "--group", "bgr_home", "--connector", "atlassian", "--config", "host=jira.example.com", "--label", "dc-jira")
	if r.code != 0 || len(h.g.Confirm.Proofs) != 1 || len(h.g.StepUpRequests) != steps {
		t.Fatalf("self-hosted: %d %s %d", r.code, r.err, len(h.g.StepUpRequests)-steps)
	}
	// Without the list's hint (another group), the gateway's refusal after the step-up leads to the same flow.
	r = h.run("connections", "create", "--group", "bgr_other", "--connector", "atlassian", "--config", "host=jira.example.com", "--label", "dc-jira")
	if r.code != 0 || len(h.g.Confirm.Proofs) != 2 || len(h.g.StepUpRequests) != steps+1 {
		t.Fatalf("gateway refusal: %d %s", r.code, r.err)
	}
	if r := h.run("connections", "create", "--group", "bgr_home", "--connector", "atlassian", "--config", "host", "--label", "x"); r.code != 2 {
		t.Fatalf("bad config: exit %d", r.code)
	}
}

// Without --scope the CLI names the default the gateway gives, in the request the passkey signs and on the screen; a
// --scope wins over it.
func TestCreateConnectionNamesTheDefaultScope(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 3
	h.g.Connectors.DefaultScope = gen.ConnectorListDefaultScopePersonal
	for i, tc := range []struct {
		flags []string
		want  gen.ConnectionCreateScope
	}{{nil, "personal"}, {[]string{"--scope", "shared"}, "shared"}} {
		r := h.run(append([]string{"connections", "create", "--group", "bgr_home", "--connector", "github", "--label", "gh"}, tc.flags...)...)
		if r.code != 0 || len(h.g.Creates) != i+1 || h.g.Creates[i].Scope == nil || *h.g.Creates[i].Scope != tc.want {
			t.Fatalf("%v: %d %s, created %+v", tc.flags, r.code, r.err, h.g.Creates)
		}
		if said := strings.Contains(r.err, "scope: personal"); said != (tc.flags == nil) {
			t.Errorf("%v: %s", tc.flags, r.err)
		}
	}
}

// A gateway from before the default scope names none, and shares what names no scope: the CLI sends that, never an empty
// scope. A default it doesn't know is refused before anything is sent.
func TestCreateConnectionAtAnOlderGateway(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.NoDefaultScope = true
	create := []string{"connections", "create", "--group", "bgr_home", "--connector", "github", "--label", "gh"}
	r := h.run(create...)
	if r.code != 0 || len(h.g.Creates) != 1 || h.g.Creates[0].Scope == nil || *h.g.Creates[0].Scope != gen.ConnectionCreateScopeShared {
		t.Fatalf("%d %s, created %+v", r.code, r.err, h.g.Creates)
	}
	h.g.NoDefaultScope, h.g.Connectors.DefaultScope = false, "everyone"
	if r := h.run(create...); r.code == 0 || !strings.Contains(r.err, "--scope") || len(h.g.Creates) != 1 {
		t.Fatalf("an unknown default: %d %s, created %+v", r.code, r.err, h.g.Creates)
	}
}

// The workspace's limits are shown with their defaults and use, a principal near or at one marked; an admin changes
// one with a step-up bound to the request, and 0 puts it back to its default.
func TestWorkspaceLimits(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.LimitUsed = map[string]int{"watches_per_principal": 420, "subscriptions_per_principal": 20}
	r := h.run("workspace", "settings", "--plain")
	if r.code != 0 || !strings.Contains(r.out, "watches_per_principal") || !strings.Contains(r.out, "near") ||
		!strings.Contains(r.out, "at limit") || !strings.Contains(r.out, "5000") {
		t.Fatalf("settings: %d\n%s\n%s", r.code, r.out, r.err)
	}
	m := h.run("workspace", "set", "--watches-per-principal", "1000", "--json").json(t)
	ls, _ := m["limits"].([]any)
	if len(ls) != 6 || h.g.Limits["watches_per_principal"] != 1000 {
		t.Fatalf("set: %v %v", m, h.g.Limits)
	}
	if l := ls[0].(map[string]any); l["value"] != float64(1000) || l["default"] != float64(500) || l["set"] != true {
		t.Fatalf("set: %v", l)
	}
	if r := h.run("workspace", "set", "--watches-per-principal", "0", "--json"); r.code != 0 || len(h.g.Limits) != 0 {
		t.Fatalf("back to the default: %d %s %v", r.code, r.err, h.g.Limits)
	}
	if r := h.run("workspace", "set", "--watches-per-principal", "-1"); r.code != 2 {
		t.Fatalf("negative: %d %s", r.code, r.err)
	}
	if r := h.run("workspace", "set"); r.code != 2 {
		t.Fatalf("nothing to change: %d %s", r.code, r.err)
	}
}

// The approval limits are workspace settings like the others; a raise the two-person rule holds is answered with the
// held approval and the pending exit code, and nothing changes until another owner or admin approves it.
func TestWorkspaceApprovalLimits(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	if r := h.run("workspace", "set", "--pending-approvals-per-principal", "10", "--json"); r.code != 0 ||
		h.g.Limits["pending_approvals_per_principal"] != 10 {
		t.Fatalf("lowered: %d %s %v", r.code, r.err, h.g.Limits)
	}
	h.g.HoldsLimitRaises = true
	r := h.run("workspace", "set", "--joiners-per-approval", "32")
	if r.code != problem.ExitApprovalPending || !strings.Contains(r.err, "apr_limits") ||
		!strings.Contains(r.err, "another owner or admin") || h.g.Limits["joiners_per_approval"] != 0 {
		t.Fatalf("held: %d\n%s\n%s %v", r.code, r.out, r.err, h.g.Limits)
	}
	if r := h.run("workspace", "set", "--pending-approvals-per-principal", "-1"); r.code != 2 {
		t.Fatalf("negative: %d %s", r.code, r.err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The secret is needed for as long as it may have to be sealed again, not while the person confirms for the last time or
// answers what comes after it is stored.
func TestCredentialIsClearedOnceItIsSealedForTheLastTime(t *testing.T) {
	for ended, want := range map[int][]string{0: {"confirm: kept", "stored: cleared"}, 1: {"confirm: kept", "confirm: cleared", "stored: cleared"}} {
		h := newHarness(t)
		h.loginAdmin()
		withConnection(h.g)
		b := newBroker(t, h.g)
		h.g.SealTarget, h.g.EntriesEnded = b.target, ended
		secret := []byte(canary.New("cleared"))
		var got []string
		look := func(when string) {
			s := "kept"
			if strings.Trim(string(secret), "\x00") == "" {
				s = "cleared"
			}
			got = append(got, when+": "+s)
		}
		env := h.env()
		var errb strings.Builder
		code := Run(t.Context(), Env{
			Args: []string{"connections", "credential", conID, "--sas", sasFor(t, b)}, Stdin: strings.NewReader(""), Stderr: &errb,
			Stdout:   writerFunc(func(p []byte) (int, error) { look("stored"); return len(p), nil }),
			StdinTTY: true, StdoutTTY: true,
			Getenv: func(k string) string { return env[k] }, HTTPClient: h.g.Client(),
			Sleep:      func(context.Context, time.Duration) error { return nil },
			OpenURL:    func(string) error { look("confirm"); return nil },
			ReadSecret: func(context.Context, string) ([]byte, error) { return secret, nil },
		})
		if got = slices.Compact(got); code != 0 || !slices.Equal(got, want) {
			t.Errorf("ended %d times: exit %d, %q, want %q: %s", ended, code, got, want, errb.String())
		}
	}
}

func TestConnectionsShowSaysSocketModeUnavailableInPool(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	reason, detail := "socket_mode_unavailable_in_pool", "Socket Mode events are not available in a broker pool yet; polling watches retain their documented gaps."
	h.g.Connections = []gen.Connection{{Id: conID, Label: "team-slack", Connector: "slack", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default",
		Abilities: &gen.ConnectionAbilities{SocketModeEvents: &gen.ConnectionAbility{Reason: &reason, Detail: &detail}}}}
	if r := h.run("connections", "show", "team-slack"); r.code != 0 || !strings.Contains(r.err, detail) {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if r := h.run("connections", "show", "team-slack", "--json"); r.code != 0 || !strings.Contains(r.out, reason) {
		t.Fatalf("%d %s", r.code, r.out)
	}
}

// An op that the service's own rule keeps from the caller isn't listed as allowed, and its help has the rule.
func TestOpsListNamesAProviderRule(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	h.tty = true
	h.g.Catalog.Ops[0].Connections[0].ProviderRule = label("This is Demo's rule (https://demo.example/terms).")
	if r := h.run("ops", "list"); r.code != 0 || !strings.Contains(r.out, "github-org:provider rule") || strings.Contains(r.out, "github-org:allow") {
		t.Errorf("%d %s%s", r.code, r.out, r.err)
	}
	if r := h.run("github", "issue", "get", "--help"); r.code != 0 || !strings.Contains(r.out, "Demo's rule") {
		t.Errorf("%d %s%s", r.code, r.out, r.err)
	}
}
