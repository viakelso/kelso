package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/sdk/go/api"
)

// --propose records the changes a command would make; the reads and previews it makes on the way go out.
func TestProposeRecordsChanges(t *testing.T) {
	h := newHarness(t)
	h.login() // a device login: no top level, as an agent's
	h.g.Groups = append(h.g.Groups, gen.BrokerGroup{Id: "bgr_lab", Name: "lab", RequiredAssurance: gen.BrokerGroupRequiredAssuranceNone})
	draft := filepath.Join(h.dir, draftName)

	r := h.run("--propose", "permissions", "set", "--write", "deny")
	if r.code != 0 || r.json(t)["recorded"] != true || r.json(t)["index"] != float64(0) || r.json(t)["path"] != "/v1/admin/permissions" {
		t.Fatalf("record: %d %s %s", r.code, r.out, r.err)
	}
	// The read and the preview went out; the PUT didn't.
	if len(h.g.Perms.Previews) != 1 || len(h.g.Perms.Puts) != 0 {
		t.Fatalf("sent: previews %d puts %d", len(h.g.Perms.Previews), len(h.g.Perms.Puts))
	}
	// A second permission settings change isn't recorded: built from the settings as they are now, it would undo the
	// first, and the gateway refuses such a set (each is shown against the active settings). The draft keeps one.
	r = h.run("--propose", "permissions", "set", "--outward", "allow")
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || !strings.Contains(r.err, "in one command") ||
		len(h.g.StepUpRequests) != 0 || len(h.g.Perms.Puts) != 0 {
		t.Fatalf("record a second permissions change: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 1 {
		t.Fatalf("draft after the refusal: %+v %v", d, err)
	}
	// A change needing a step-up asks for none under --propose: the set's one touch covers it.
	r = h.run("--propose", "brokers", "join-token", "default")
	if r.code != 0 || r.json(t)["index"] != float64(1) || len(h.g.StepUpRequests) != 0 {
		t.Fatalf("record a join token: %d %s %s", r.code, r.out, r.err)
	}
	// The flag stands anywhere among the globals, and the text output says what happened.
	h.tty = true
	r = h.run("brokers", "join-token", "lab", "--propose")
	h.tty = false
	if r.code != 0 || !strings.Contains(r.err, "Recorded as item 3 of the proposal: POST /v1/admin/broker-groups/bgr_lab/") {
		t.Fatalf("record (text): %d %s %s", r.code, r.out, r.err)
	}
	if fi, err := os.Stat(draft); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("draft: %v %v", fi, err)
	}

	// The dry run lists the draft; sending needs a title.
	r = h.run("admin", "propose", "--dry-run")
	if r.code != 0 || !strings.Contains(r.out, `\"write\":\"deny\"`) || !strings.Contains(r.out, "join-token") {
		t.Fatalf("dry run: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("admin", "propose"); r.code != 2 {
		t.Fatalf("no title: %d %s", r.code, r.err)
	}
	r = h.run("admin", "propose", "--title", "Tidy permissions", "--notes", "my words")
	if r.code != 0 || r.json(t)["status"] != "proposed" || !strings.Contains(r.err, h.g.URL()+"/change-sets/chs_") {
		t.Fatalf("propose: %d %s %s", r.code, r.out, r.err)
	}
	p := h.g.Sets.Proposals[0]
	if p.Title != "Tidy permissions" || p.Notes == nil || *p.Notes != "my words" || len(p.Items) != 3 ||
		p.Items[0].Method != "PUT" || (*p.Items[0].Body)["write"] != "deny" {
		t.Fatalf("proposal: %+v", p)
	}
	if _, err := os.Stat(draft); !os.IsNotExist(err) {
		t.Fatalf("the draft stays after proposing: %v", err)
	}
	if r := h.run("admin", "propose", "--title", "again"); r.code == 0 {
		t.Fatalf("nothing recorded: %d %s", r.code, r.err)
	}

	// A refused proposal keeps the draft, to fix or drop.
	if err := saveDraft(draft, draft2("/v1/agents")); err != nil {
		t.Fatal(err)
	}
	if r := h.run("admin", "propose", "--title", "t"); r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" {
		t.Fatalf("refused proposal: %d %s", r.code, r.err)
	}
	if _, err := os.Stat(draft); err != nil {
		t.Fatalf("the draft is gone after a refusal: %v", err)
	}
	r = h.run("admin", "propose", "--discard")
	if _, err := os.Stat(draft); r.code != 0 || !os.IsNotExist(err) {
		t.Fatalf("discard: %d %v", r.code, err)
	}
	// Without --propose a command sends its change.
	if r := h.run("permissions", "set", "--write", "deny"); r.code != 0 && !strings.Contains(r.err, "top level") {
		t.Fatalf("plain: %d %s", r.code, r.err)
	}
}

func TestChangeSetDecisions(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.run("--propose", "permissions", "set", "--write", "deny")
	h.run("--propose", "brokers", "join-token", "default")
	r := h.run("admin", "propose", "--title", "Two changes")
	id, _ := r.json(t)["id"].(string)
	if r.code != 0 || id == "" {
		t.Fatalf("propose: %d %s %s", r.code, r.out, r.err)
	}

	r = h.run("admin", "change-sets", "list", "--status", "proposed")
	if sets, _ := r.json(t)["change_sets"].([]any); r.code != 0 || len(sets) != 1 {
		t.Fatalf("list: %d %s", r.code, r.out)
	}
	h.tty = true
	r = h.run("admin", "change-sets", "show", id)
	h.tty = false
	if r.code != 0 || !strings.Contains(r.out, "Gateway's summary: 2 change(s)") || !strings.Contains(r.out, `words: "Two changes"`) ||
		!strings.Contains(r.out, "2. POST /v1/admin/broker-groups/bgr_default/join-tokens") {
		t.Fatalf("show: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("admin", "change-sets", "show", "chs_bad"); r.code != 2 {
		t.Fatalf("bad id: %d %s", r.code, r.err)
	}

	// Confirm: one step-up in the browser, bound to the confirm request of this set and its digest.
	r = h.run("admin", "change-sets", "confirm", id)
	if r.code != 0 || r.json(t)["change_set"].(map[string]any)["status"] != "applied" {
		t.Fatalf("confirm: %d %s %s", r.code, r.out, r.err)
	}
	sr := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	if sr.Route != "/v1/admin/change-sets/{id}/confirm" || sr.Params == nil || (*sr.Params)["id"] != id ||
		sr.Body.(map[string]any)["digest"] != "d"+id {
		t.Fatalf("step-up bound to %+v", sr)
	}
	if r := h.run("admin", "change-sets", "confirm", id); r.code == 0 {
		t.Fatalf("confirm twice: %d %s", r.code, r.err)
	}

	// Undo some items, with a touch.
	r = h.run("admin", "change-sets", "undo", id, "--item", "2") // the second one, as show and the page number it
	if r.code != 0 || len(h.g.Sets.Undos) != 1 || (*h.g.Sets.Undos[0].Items)[0] != 1 {
		t.Fatalf("undo: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("admin", "change-sets", "undo", id, "--item", "x"); r.code != 2 {
		t.Fatalf("bad item: %d %s", r.code, r.err)
	}
	if r := h.run("admin", "change-sets", "undo", id, "--item", "0"); r.code != 2 || !strings.Contains(r.err, "the first is 1") || len(h.g.Sets.Undos) != 1 {
		t.Fatalf("item 0: %d %s", r.code, r.err)
	}
	// Changes of others that the undo would undo too are named before anybody touches a passkey.
	set, who := h.g.Sets.Sets[id], "Ann"
	set.Status, set.Items[0].Status, set.Items[0].Undo = "ended", "applied", "policy"
	set.PolicyChangesByOthers = &[]gen.ChangeSetPolicyChange{{Version: 7, By: "usr_ann", Name: &who, At: time.Now()},
		{Version: 8, By: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: &who, At: time.Now()}} // the second by the caller
	asked := len(h.g.StepUpRequests)
	r = h.run("admin", "change-sets", "undo", id)
	if r.code != 1 || !strings.Contains(r.err, "Ann (usr_ann) activated policy version 7 at ") ||
		!strings.Contains(r.err, "you activated policy version 8 at ") || !strings.Contains(r.err, "--with-others") ||
		len(h.g.StepUpRequests) != asked || len(h.g.Sets.Undos) != 1 {
		t.Fatalf("undo over a change by others: %d %s %s", r.code, r.out, r.err)
	}
	if r = h.run("admin", "change-sets", "undo", id, "--with-others"); r.code != 0 || !strings.Contains(r.err, "Ann (usr_ann) activated") || len(h.g.Sets.Undos) != 2 || h.g.Sets.Undos[1].UndoOthers == nil {
		t.Fatalf("undo with the changes of others: %d %s %s", r.code, r.out, r.err)
	}

	// Deny another set.
	h.run("--propose", "permissions", "set", "--write", "ask")
	id2, _ := h.run("admin", "propose", "--title", "t").json(t)["id"].(string)
	if r := h.run("admin", "change-sets", "deny", id2); r.code != 0 || r.json(t)["status"] != "denied" {
		t.Fatalf("deny: %d %s %s", r.code, r.out, r.err)
	}
}

// A set that fails to apply exits 1 with change_set_failed, in JSON and in text, after printing the set: the error
// names the item it stopped at, its request and why.
func TestChangeSetConfirmFailureExits(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.g.Sets.Failure = &fakegw.ItemFailure{Index: 1, Problem: "conflict", Detail: "the policy changed beside the set"}
	propose := func() string {
		h.run("--propose", "permissions", "set", "--write", "deny")
		h.run("--propose", "brokers", "join-token", "default")
		id, _ := h.run("admin", "propose", "--title", "Two changes").json(t)["id"].(string)
		if id == "" {
			t.Fatal("no set proposed")
		}
		return id
	}

	id := propose()
	r := h.run("admin", "change-sets", "confirm", id)
	e := r.errJSON(t)
	msg, _ := e["message"].(string)
	if r.code != 1 || e["code"] != "change_set_failed" || e["exit"] != float64(1) || e["detail"] != "conflict" ||
		!strings.Contains(msg, "failed at item 2 (POST /v1/admin/broker-groups/bgr_default/join-tokens)") ||
		!strings.Contains(msg, "the policy changed beside the set") {
		t.Fatalf("confirm --json: %d %s %s", r.code, r.out, r.err)
	}
	if r.json(t)["change_set"].(map[string]any)["status"] != "failed" {
		t.Fatalf("the set isn't printed: %s", r.out)
	}

	id = propose()
	h.tty = true
	r = h.run("admin", "change-sets", "confirm", id)
	h.tty = false
	if r.code != 1 || !strings.Contains(r.out, id+"  failed") || !strings.Contains(r.out, "failed: conflict the policy changed beside the set") ||
		!strings.Contains(r.err, "failed at item 2 (POST /v1/admin/broker-groups/bgr_default/join-tokens): the policy changed beside the set") ||
		!strings.Contains(r.err, "(conflict)") || !strings.Contains(r.err, "kelso admin change-sets show "+id) {
		t.Fatalf("confirm (text): %d %s %s", r.code, r.out, r.err)
	}

	// The set stops before any item fails (its apply timeout): the first skipped item is named.
	h.g.Sets.Failure = &fakegw.ItemFailure{Index: 0, Detail: "not applied: the set reached its apply timeout before this change"}
	id = propose()
	r = h.run("admin", "change-sets", "confirm", id)
	if msg, _ := r.errJSON(t)["message"].(string); r.code != 1 || !strings.Contains(msg, "failed at item 1 (PUT /v1/admin/permissions)") ||
		!strings.Contains(msg, "apply timeout") {
		t.Fatalf("confirm, timed out: %d %s %s", r.code, r.out, r.err)
	}
}

func TestSetupModeCommands(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	if r := h.run("admin", "setup-mode", "show"); r.code != 0 || !strings.Contains(r.err, "No setup mode is open") ||
		!strings.Contains(r.err, h.g.URL()+"/setup-mode") {
		t.Fatalf("show none: %d %s %s", r.code, r.out, r.err)
	}
	name := "setup-agent"
	now := time.Now()
	h.g.Sets.Mode = &gen.SetupMode{Id: "stm_x", Agent: gen.ChangeSetActor{Principal: "agt_x", Name: &name}, ChangeSet: "chs_x",
		OpenedAt: now, ExpiresAt: now.Add(15 * time.Minute), OpenedBy: "usr_x"}
	if r := h.run("admin", "setup-mode", "show"); r.code != 0 || !strings.Contains(r.out, "setup-agent (agt_x)") {
		t.Fatalf("show: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("admin", "setup-mode", "end"); r.code != 0 || !strings.Contains(r.err, "kelso admin change-sets undo chs_x") || h.g.Sets.Mode != nil {
		t.Fatalf("end: %d %s %s", r.code, r.out, r.err)
	}
}

// In setup mode the mode's agent makes allowlisted changes directly, the loosening ones included: the touch that
// opened the mode is their step-up, so the CLI asks for none and sends the request (30 Agent-driven setup). What the
// mode doesn't cover is refused by the gateway, and the CLI says it needs the person.
func TestSetupModeSendsWithoutAStepUp(t *testing.T) {
	h := newHarness(t)
	h.login() // the agent's device login: no top level
	withConnection(h.g)
	name, covers := "setup-agent", true
	now := time.Now()
	h.g.Sets.Mode = &gen.SetupMode{Id: "stm_x", Agent: gen.ChangeSetActor{Principal: "agt_x", Name: &name}, ChangeSet: "chs_x",
		OpenedAt: now, ExpiresAt: now.Add(15 * time.Minute), OpenedBy: "usr_x"}
	h.g.Sets.CoversYou = &covers
	h.g.Sets.Elevate = func(method, path string) bool { return method == "PUT" && path == "/v1/admin/permissions" }

	r := h.run("permissions", "set", "--outward", "allow")
	if r.code != 0 || len(h.g.Perms.Puts) != 1 || len(h.g.StepUpSummaries) != 0 || !strings.Contains(r.err, "Setup mode is open") ||
		len(h.g.Sets.Elevated) != 1 {
		t.Fatalf("loosening in setup mode: %d %s %s (puts %d, step-ups %d)", r.code, r.out, r.err, len(h.g.Perms.Puts), len(h.g.StepUpSummaries))
	}
	// Off the allowlist: sent, refused by the gateway, and the CLI names the person.
	r = h.run("connections", "remove", "github-org")
	if r.code != 4 || len(h.g.StepUpSummaries) != 0 || h.g.Connections[0].Status == gen.ConnectionStatusRemoved ||
		!strings.Contains(r.err, "setup mode doesn't cover") || !strings.Contains(r.err, "needs the person") {
		t.Fatalf("outside the mode: %d %s", r.code, r.err)
	}
	// A mode open for another agent covers nothing of this one: the top level is needed as without a mode.
	covers = false
	before := len(h.g.Perms.Puts)
	r = h.run("permissions", "set", "--outward", "deny", "--high-risk", "allow")
	if r.code != 4 || len(h.g.Perms.Puts) != before || !strings.Contains(r.err, "kelso login --admin") {
		t.Fatalf("another agent's mode: %d %s", r.code, r.err)
	}
}

func draft2(path string) draft {
	return draft{Items: []api.ChangeSetItemInput{{Method: "POST", Path: path}}}
}

// The list of change sets is paged: the CLI reads every page, so no set is left out however many there are.
func TestChangeSetListReadsEveryPage(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Sets.PageSize = 2
	for i := range 5 {
		h.run("--propose", "permissions", "set", "--write", "deny")
		if r := h.run("admin", "propose", "--title", "Set "+strconv.Itoa(i)); r.code != 0 {
			t.Fatalf("propose: %d %s", r.code, r.err)
		}
	}
	r := h.run("admin", "change-sets", "list")
	if sets, _ := r.json(t)["change_sets"].([]any); r.code != 0 || len(sets) != 5 {
		t.Fatalf("list: %d %s", r.code, r.out)
	}
}

// A connection's creation or adoption writes the policy itself: a policy version, an activation or the
// permission settings recorded after it would be shown against the policy before that write, and the gateway refuses
// such a set. The CLI doesn't record it; the other order is recorded.
func TestProposeRefusesAPolicyChangeAfterAConnectionWritesThePolicy(t *testing.T) {
	rec := func(method, path string) api.ChangeSetItemInput {
		return api.ChangeSetItemInput{Method: api.ChangeSetItemInputMethod(method), Path: path}
	}
	create := rec("POST", "/v1/admin/connections")
	adopt := rec("POST", "/v1/admin/connections/con_x/adopt")
	rename := rec("POST", "/v1/admin/connections/con_x/rename")
	for _, c := range []struct {
		prev         api.ChangeSetItemInput
		method, path string
		refused      bool
	}{
		{create, "PUT", "/v1/admin/permissions", true},
		{adopt, "POST", "/v1/admin/policies", true},
		{adopt, "POST", "/v1/admin/policies/3/activate", true},
		{rename, "PUT", "/v1/admin/permissions", false},
		{rec("POST", "/v1/admin/connections/con_x/disable"), "PUT", "/v1/admin/permissions", false},
		{rec("PUT", "/v1/admin/permissions"), "POST", "/v1/admin/connections", false},
		{rec("POST", "/v1/admin/policies"), "POST", "/v1/admin/connections/con_x/rename", false},
	} {
		err := afterPolicyItem(draft{Items: []api.ChangeSetItemInput{c.prev}}, c.method, c.path)
		if (err != nil) != c.refused || c.refused && !strings.Contains(err.Error(), "before") {
			t.Errorf("%s %s after %s %s: %v", c.method, c.path, c.prev.Method, c.prev.Path, err)
		}
	}
}

// An activation item shows what the version changes against the active one: the gateway's summary with the
// permission settings in the settings page's words, each setting, and the line diff.
func TestChangeSetShowListsWhatAnActivationChanges(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	var v gen.ChangeSet
	if err := json.Unmarshal([]byte(`{"id":"chs_abcdefghijklmnopqrstuvwxyz","kind":"proposal","status":"proposed","title":"Roll back","digest":"d",
		"summary":"Widens: write","loosens":true,"proposed_by":{"principal":"agt_x"},"created_at":"2026-12-13T10:00:00Z",
		"follow_ups":[],"items":[{"index":0,"method":"POST","path":"/v1/admin/policies/2/activate",
		"route":"POST /v1/admin/policies/{version}/activate","kind":"policy_activate","status":"pending","undo":"policy",
		"diff":{"summary":"Activate policy version 2 (replaces version 3): 1 line added, 1 removed; Permission settings: Write: Ask me → Allowed",
		"lines":[{"op":" ","text":"rules: []"},{"op":"+","text":"permissions: { write: allow }"},{"op":"-","text":"permissions: { write: ask }"}],
		"fields":[{"name":"Write","value":"Ask me → Allowed"}]}}]}`), &v); err != nil {
		t.Fatal(err)
	}
	h.g.Sets.Sets = map[string]*gen.ChangeSet{v.Id: &v}
	h.tty = true
	r := h.run("admin", "change-sets", "show", v.Id)
	h.tty = false
	for _, want := range []string{"Activate policy version 2 (replaces version 3): 1 line added, 1 removed; Permission settings: Write: Ask me → Allowed",
		"   Write: Ask me → Allowed", "   + permissions: { write: allow }", "   - permissions: { write: ask }"} {
		if r.code != 0 || !strings.Contains(r.out, want) {
			t.Fatalf("show lacks %q: %d %s %s", want, r.code, r.out, r.err)
		}
	}
}

// policy apply runs in setup mode as push and activate do, without the replay of recent decisions: that reads the
// workspace's decision log, which no agent reads, so the draft is checked and its fixtures run instead, a note says
// the replay was skipped and why, and a widening version asks for no step-up.
func TestPolicyApplyInSetupMode(t *testing.T) {
	h := newHarness(t)
	h.login() // the agent's device login: no top level
	name, covers := "setup-agent", true
	now := time.Now()
	h.g.Sets.Mode = &gen.SetupMode{Id: "stm_x", Agent: gen.ChangeSetActor{Principal: "agt_x", Name: &name}, ChangeSet: "chs_x",
		OpenedAt: now, ExpiresAt: now.Add(15 * time.Minute), OpenedBy: "usr_x"}
	h.g.Sets.CoversYou = &covers
	h.g.Sets.Elevate = func(_, path string) bool { return strings.HasPrefix(path, "/v1/admin/policies") }
	fx := writeFile(t, "f.yaml", "- name: reads allowed\n")
	r := h.run("policy", "apply", writeFile(t, "wide.yaml", "rules: [] # widen\n"), "--fixtures", fx)
	if r.code != 0 || r.json(t)["active"] != true || len(h.g.Tests) != 0 || len(h.g.StepUpRequests) != 0 ||
		len(h.g.Policy.CheckedFixtures) != 1 || h.g.Policy.CheckedFixtures[0] != "- name: reads allowed\n" ||
		!strings.Contains(r.err, "Skipped the replay of recent decisions") || !strings.Contains(r.err, "decision log") ||
		!slices.Contains(h.g.Sets.Elevated, "POST /v1/admin/policies/2/activate") {
		t.Fatalf("apply in setup mode: %d %s %s (tests %d, elevated %v)", r.code, r.out, r.err, len(h.g.Tests), h.g.Sets.Elevated)
	}
	// A failing fixture stops the apply before anything is stored, as without the mode.
	msg := "got allow"
	h.g.Policy.Check = gen.PolicyCheck{Valid: true, Fixtures: &[]gen.PolicyFixtureResult{{Name: "reads allowed", Message: &msg}}}
	versions := len(h.g.Policy.Versions)
	r = h.run("policy", "apply", writeFile(t, "p.yaml", "rules: []\n"), "--fixtures", fx)
	if r.code != 1 || r.errJSON(t)["code"] != "policy_test_failed" || !strings.Contains(r.err, "reads allowed") ||
		len(h.g.Policy.Versions) != versions || len(h.g.Tests) != 0 {
		t.Fatalf("apply with a failing fixture in setup mode: %d %s", r.code, r.err)
	}
	// An invalid draft is refused with its line.
	line := 1
	h.g.Policy.Check = gen.PolicyCheck{Error: &gen.PolicyProblem{Message: "bad", Line: &line}}
	r = h.run("policy", "apply", writeFile(t, "bad.yaml", "rules: [\n"))
	if r.code != 2 || !strings.Contains(r.err, "bad.yaml:1: bad") || len(h.g.Policy.Versions) != versions {
		t.Fatalf("apply an invalid draft in setup mode: %d %s", r.code, r.err)
	}
}

// --propose never records a secret: a write-only body field (an identity provider's client_secret) or a credential,
// sealed or not. The draft, and so `admin propose --dry-run` and the change set, would keep it.
func TestProposeRefusesSecrets(t *testing.T) {
	h := newHarness(t)
	h.login()
	draft := filepath.Join(h.dir, draftName)
	r := h.runIn("s3cr3t-in-propose\n", "--propose", "idp", "add", "--issuer", "https://idp.example", "--client-id", "kelso",
		"--client-auth", "client_secret_basic", "--client-secret-stdin")
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || strings.Contains(r.out+r.err, "s3cr3t-in-propose") {
		t.Fatalf("idp add --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 0 {
		t.Fatalf("draft after the refusal: %+v %v", d, err)
	}
	if r := h.run("admin", "propose", "--dry-run"); strings.Contains(r.out+r.err, "s3cr3t-in-propose") {
		t.Fatalf("dry run shows the secret: %s %s", r.out, r.err)
	}
	// Refused before reading: with nothing on standard input it is still the refusal, not a missing secret.
	r = h.runIn("", "--propose", "idp", "add", "--issuer", "https://idp.example", "--client-id", "kelso",
		"--client-auth", "client_secret_basic", "--client-secret-stdin")
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" {
		t.Fatalf("idp add --propose, empty input: %d %s %s", r.code, r.out, r.err)
	}

	// An admin sign-in, so the command gets as far as the credential.
	h = newHarness(t)
	h.loginAdmin()
	draft = filepath.Join(h.dir, draftName)
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	secret := canary.New("credential")
	r = h.runIn(secret+"\n", "--propose", "connections", "credential", "github-org", "--sas", sasFor(t, b))
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || strings.Contains(r.out+r.err, secret) {
		t.Fatalf("credential --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 0 {
		t.Fatalf("draft after the credential: %+v %v", d, err)
	}
}

// --propose records only the routes a change set may carry: anything else is refused before it reaches the draft.
func TestProposeRefusesRoutesOffTheAllowlist(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	draft := filepath.Join(h.dir, draftName)
	r := h.run("--propose", "settings", "team", "set", "--invite-ttl", "72h")
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || !strings.Contains(r.err, "/v1/admin/settings/team") {
		t.Fatalf("settings team set --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 0 {
		t.Fatalf("draft after the refusal: %+v %v", d, err)
	}
	// An allowlisted route is still recorded.
	if r := h.run("--propose", "permissions", "set", "--write", "deny"); r.code != 0 {
		t.Fatalf("permissions set --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 1 {
		t.Fatalf("draft after an allowlisted change: %+v %v", d, err)
	}
}

// The CLI's copy of the change-set allowlist is the gateway's (gateway/internal/changeset/allowlist.go).
func TestProposeRoutesMatchTheGateway(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "gateway", "internal", "changeset", "allowlist.go"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, m := range regexp.MustCompile(`Route: "([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		want = append(want, m[1])
	}
	if len(want) == 0 || !slices.Equal(proposeRoutes, want) {
		t.Fatalf("proposeRoutes = %q\nthe gateway's allowlist = %q", proposeRoutes, want)
	}
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/v1/admin/policies", true},
		{"POST", "/v1/admin/connections/con_x/rename", true},
		{"POST", "/v1/admin/connections/con_x/rename/more", false},
		{"POST", "/v1/admin/connections//rename", false},
		{"GET", "/v1/admin/policies", false},
		{"PUT", "/v1/admin/settings/team", false},
	} {
		if _, got := proposable(c.method, c.path); got != c.want {
			t.Errorf("proposable(%s %s) = %v", c.method, c.path, got)
		}
	}
}

// Every secret read goes through readSecret, which refuses under --propose before it reads: the ntfy topic and token
// never reach the draft, and nothing is read from standard input.
func TestProposeRefusesNotifySecrets(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	draft := filepath.Join(h.dir, draftName)
	topic, token := canary.New("topic"), canary.New("token")
	r := h.runIn(topic+"\n"+token+"\n", "--propose", "notify", "set", "ntfy", "--with-token")
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || strings.Contains(r.out+r.err, topic) ||
		strings.Contains(r.out+r.err, token) {
		t.Fatalf("notify set ntfy --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 0 {
		t.Fatalf("draft after the refusal: %+v %v", d, err)
	}
	// Refused before reading: with nothing on standard input it is still the refusal, not a missing topic.
	if r := h.runIn("", "--propose", "notify", "set", "ntfy"); r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" {
		t.Fatalf("notify set ntfy --propose, empty input: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.runIn("", "--propose", "notify", "set", "webhook"); r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" {
		t.Fatalf("notify set webhook --propose, empty input: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.runIn("", "--propose", "notify", "set", "telegram", "--chat-id", "@chan"); r.code != 4 ||
		r.errJSON(t)["code"] != "change_set_not_allowed" {
		t.Fatalf("notify set telegram --propose, empty input: %d %s %s", r.code, r.out, r.err)
	}
}

// --propose refuses a value at one of its route's write-only positions only: a free-form object (a watch's args, a
// policy document) keeps url, token and the like, recorded for the reviewer to see.
func TestProposeKeepsFreeFormKeys(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	var kinds api.WatchKindList
	if err := json.Unmarshal([]byte(`{"items":[{"kind":"gitlab.issue.changed","op":"gitlab.issue.list@1",
		"cadence":{"min_s":30,"max_s":300},"events":{"issue.created":{"class":"activity","cap_s":300}}}]}`), &kinds); err != nil {
		t.Fatal(err)
	}
	h.g.Connections = []gen.Connection{{Id: conID, Label: "gitlab-main", Connector: "gitlab", Status: gen.ConnectionStatusActive}}
	ev.SetWatchKinds(conID, kinds.Items)
	draft := filepath.Join(h.dir, draftName)
	r := h.run("--propose", "watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub,
		"--args", `{"url":"https://gitlab.example.org/g/p","token":"label-name","code":"c"}`)
	if r.code != 0 {
		t.Fatalf("watches create --propose: %d %s %s", r.code, r.out, r.err)
	}
	src := "version: 1\nrules:\n  - match: { connection: web, op: http.get, args: { url: \"https://hooks.example.org/allowed\" } }\n    verdict: allow\n"
	if r := h.run("--propose", "policy", "push", writeFile(t, "p.yaml", src)); r.code != 0 {
		t.Fatalf("policy push --propose: %d %s %s", r.code, r.out, r.err)
	}
	d, err := loadDraft(draft)
	if err != nil || len(d.Items) != 2 {
		t.Fatalf("draft: %+v %v", d, err)
	}
	raw, _ := json.Marshal(d.Items)
	for _, v := range []string{`"connection":"` + conID + `"`, "https://gitlab.example.org/g/p", "label-name", "https://hooks.example.org/allowed"} {
		if !strings.Contains(string(raw), v) {
			t.Fatalf("the draft lost %s: %s", v, raw)
		}
	}
}

// The recorder checks the allowlisted route's write-only paths: with a write-only path given to POST /v1/watches, a
// watch whose args hold a value there is refused and never reaches the draft, and one without is recorded. No
// allowlisted route has a write-only path today, so this is the test that keeps the check wired.
func TestProposeRefusesAWriteOnlyPathOfItsRoute(t *testing.T) {
	prev := writeOnlyPaths
	writeOnlyPaths = func() (map[string][][]string, error) {
		return map[string][][]string{"POST /v1/watches": {{"args", "secret"}}}, nil
	}
	t.Cleanup(func() { writeOnlyPaths = prev })
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	var kinds api.WatchKindList
	if err := json.Unmarshal([]byte(`{"items":[{"kind":"gitlab.issue.changed","op":"gitlab.issue.list@1",
		"cadence":{"min_s":30,"max_s":300},"events":{"issue.created":{"class":"activity","cap_s":300}}}]}`), &kinds); err != nil {
		t.Fatal(err)
	}
	h.g.Connections = []gen.Connection{{Id: conID, Label: "gitlab-main", Connector: "gitlab", Status: gen.ConnectionStatusActive}}
	ev.SetWatchKinds(conID, kinds.Items)
	draft := filepath.Join(h.dir, draftName)
	secret := canary.New("watch-secret")
	r := h.run("--propose", "watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub,
		"--args", `{"secret":"`+secret+`"}`)
	if r.code != 4 || r.errJSON(t)["code"] != "change_set_not_allowed" || !strings.Contains(r.err, "args.secret") ||
		strings.Contains(r.out+r.err, secret) {
		t.Fatalf("a write-only path --propose: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 0 {
		t.Fatalf("draft after the refusal: %+v %v", d, err)
	}
	if r := h.run("--propose", "watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub,
		"--args", `{"project":42}`); r.code != 0 {
		t.Fatalf("without the write-only path: %d %s %s", r.code, r.out, r.err)
	}
	if d, err := loadDraft(draft); err != nil || len(d.Items) != 1 {
		t.Fatalf("draft: %+v %v", d, err)
	}
}

// writeOnlyAt finds a value at one of the given write-only paths, through array items, and nothing else.
func TestWriteOnlyAt(t *testing.T) {
	paths := [][]string{{"client_secret"}, {"webhook", "url"}, {"list", "*", "key"}}
	for _, c := range []struct {
		v    any
		want string
	}{
		{map[string]any{"a": 1, "url": "x", "args": map[string]any{"client_secret": "y"}}, ""},
		{map[string]any{"client_secret": "x"}, "client_secret"},
		{map[string]any{"webhook": map[string]any{"url": nil}}, "webhook.url"},
		{map[string]any{"list": []any{map[string]any{"n": 1}, map[string]any{"key": "k"}}}, "list.*.key"},
		{map[string]any{"list": map[string]any{"key": "k"}}, ""},
	} {
		if got := writeOnlyAt(c.v, paths); got != c.want {
			t.Errorf("%v: %q, want %q", c.v, got, c.want)
		}
	}
}
