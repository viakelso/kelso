package app

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func TestPermissionsShowAndSet(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withGitHubAccount(h)
	h.g.Connections[0].Label = "github-org"
	h.g.StepUpAfter = 1

	r := h.run("permissions", "show", "--locale", "de")
	if r.code != 0 || r.json(t)["version"] != float64(1) || r.json(t)["shortcut"] != "trusted-writes" ||
		h.g.Perms.Locales[0] != "de" {
		t.Fatalf("show: %d %s %s", r.code, r.out, r.err)
	}
	settings, _ := r.json(t)["settings"].(map[string]any)
	if settings["outward"] != "ask" {
		t.Fatalf("settings: %v", settings)
	}

	// Tightening saves at once over the version read, without a step-up.
	r = h.run("permissions", "set", "--shortcut", "approve-writes")
	if r.code != 0 || r.json(t)["version"] != float64(2) || r.json(t)["shortcut"] != "approve-writes" ||
		len(h.g.StepUpRequests) != 0 || !strings.Contains(r.err, "Saved as policy version 2") {
		t.Fatalf("tighten: %d %s %s", r.code, r.out, r.err)
	}
	put := h.g.Perms.Puts[0]
	if put.Shortcut == nil || *put.Shortcut != "approve-writes" || put.Read != nil || put.Write != nil {
		t.Fatalf("a shortcut replaces the four: %+v", put)
	}

	// A dry run of a loosening previews it and changes nothing.
	r = h.run("permissions", "set", "--outward", "allow", "--dry-run")
	if r.code != 0 || r.json(t)["widening"] != true || len(h.g.Perms.Puts) != 1 ||
		!strings.Contains(r.err, "This loosens what agents may do: permissions.outward is looser") {
		t.Fatalf("dry run: %d %s %s", r.code, r.out, r.err)
	}

	// Loosening takes a step-up in the browser, bound to the PUT, its body and the version read.
	r = h.run("permissions", "set", "--outward", "allow")
	if r.code != 0 || r.json(t)["version"] != float64(3) || r.json(t)["widening"] != true {
		t.Fatalf("loosen: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, h.g.URL()+"/step-up/cch_") || len(h.g.StepUpRequests) != 1 {
		t.Fatalf("no step-up link:\n%s", r.err)
	}
	sr := h.g.StepUpRequests[0]
	if sr.Method != "PUT" || sr.Route != "/v1/admin/permissions" || sr.ExpectedVersion == nil || *sr.ExpectedVersion != `"p2"` {
		t.Fatalf("step-up bound to %+v", sr)
	}

	// With --locale the PUT carries ?locale=, and the step-up is bound to it too.
	r = h.run("permissions", "set", "--write", "allow", "--locale", "de")
	if r.code != 0 || r.json(t)["widening"] != true || len(h.g.StepUpRequests) != 2 {
		t.Fatalf("loosen with --locale: %d %s %s", r.code, r.out, r.err)
	}
	if sr := h.g.StepUpRequests[1]; sr.Params == nil || (*sr.Params)["locale"] != "de" {
		t.Fatalf("step-up bound to %+v", sr)
	}

	// One connection: a per-action override (a loosening when it allows), and back to the workspace's.
	r = h.run("permissions", "set", "--connection", "github-org", "--op", "github.repo.delete=allow", "--op", "github.issue.list=deny")
	if r.code != 0 || len(h.g.StepUpRequests) != 3 {
		t.Fatalf("override: %d %s %s", r.code, r.out, r.err)
	}
	last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]
	ops := (*last.Services)[conID].Ops
	if ops == nil || (*ops)["github.repo.delete"].Permission != "allow" || (*ops)["github.repo.delete"].Categories != nil ||
		(*ops)["github.issue.list"].Permission != "deny" {
		t.Fatalf("overrides sent: %+v", last.Services)
	}
	r = h.run("permissions", "set", "--connection", "github-org", "--inherit")
	if r.code != 0 || len(h.g.StepUpRequests) != 3 {
		t.Fatalf("inherit: %d %s %s", r.code, r.out, r.err)
	}
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; last.Services != nil && len(*last.Services) != 0 {
		t.Fatalf("inherit kept the entry: %+v", last.Services)
	}

	// The protection against steering: turning it on is a tightening, off again a loosening.
	r = h.run("permissions", "set", "--steering", "ask")
	if r.code != 0 || r.json(t)["steering"] != "ask" || len(h.g.StepUpRequests) != 3 {
		t.Fatalf("steering on: %d %s %s", r.code, r.out, r.err)
	}
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; last.Steering == nil || *last.Steering != "ask" {
		t.Fatalf("steering sent: %+v", last)
	}
	r = h.run("permissions", "set", "--steering", "off")
	if r.code != 0 || r.json(t)["steering"] != "off" || len(h.g.StepUpRequests) != 4 {
		t.Fatalf("steering off: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("permissions", "set", "--connection", "github-org", "--steering", "ask")
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; r.code != 0 || last.Services == nil ||
		(*last.Services)[conID].Steering == nil || *(*last.Services)[conID].Steering != "ask" {
		t.Fatalf("service steering: %d %s %s", r.code, r.out, r.err)
	}

	// "Send as you": allowing it is a loosening (a step-up), asking again isn't.
	steps := len(h.g.StepUpRequests)
	r = h.run("permissions", "set", "--send-as-you", "allow")
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; r.code != 0 || r.json(t)["send_as_you"] != "allow" ||
		len(h.g.StepUpRequests) != steps+1 || last.SendAsYou == nil || *last.SendAsYou != "allow" {
		t.Fatalf("send as you: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("permissions", "set", "--connection", "github-org", "--send-as-you", "ask")
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; r.code != 0 || len(h.g.StepUpRequests) != steps+1 ||
		(*last.Services)[conID].SendAsYou == nil || *(*last.Services)[conID].SendAsYou != "ask" {
		t.Fatalf("service send as you: %d %s %s", r.code, r.out, r.err)
	}

	// How far the permissions reach: each looser value is a loosening, for the workspace and for one connection.
	steps = len(h.g.StepUpRequests)
	r = h.run("permissions", "set", "--marked", "follow", "--unknown", "allow", "--tool-definitions", "any", "--sensitive", "mark")
	if last := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]; r.code != 0 || r.json(t)["marked"] != "follow" || r.json(t)["unknown"] != "allow" ||
		r.json(t)["tool_definitions"] != "any" || r.json(t)["sensitive"] != "mark" || len(h.g.StepUpRequests) != steps+1 || last.Marked == nil {
		t.Fatalf("reach: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("permissions", "set", "--connection", "github-org", "--marked", "own_choice", "--unknown", "deny", "--tool-definitions", "pinned", "--sensitive", "hold")
	if svc := (*h.g.Perms.Puts[len(h.g.Perms.Puts)-1].Services)[conID]; r.code != 0 || svc.Marked == nil || *svc.Marked != "own_choice" ||
		svc.Unknown == nil || *svc.Unknown != "deny" || svc.ToolDefinitions == nil || *svc.ToolDefinitions != "pinned" ||
		svc.Sensitive == nil || *svc.Sensitive != "hold" {
		t.Fatalf("service reach: %d %s %s", r.code, r.out, r.err)
	}

	// A connection can be given by its id, and one that isn't there is refused before anything is sent.
	puts := len(h.g.Perms.Puts)
	if r := h.run("permissions", "set", "--connection", conID, "--read", "ask"); r.code != 0 || len(h.g.Perms.Puts) != puts+1 ||
		(*h.g.Perms.Puts[puts].Services)[conID].Read == nil {
		t.Fatalf("by id: %d %s", r.code, r.err)
	}
	if r := h.run("permissions", "set", "--connection", "nobody", "--read", "ask"); r.code == 0 || len(h.g.Perms.Puts) != puts+1 {
		t.Fatalf("no such connection: %d %s", r.code, r.err)
	}

	// Usage errors change nothing.
	puts = len(h.g.Perms.Puts)
	for _, args := range [][]string{
		{"permissions", "set"},
		{"permissions", "set", "--op", "github.repo.delete=allow"},
		{"permissions", "set", "--connection", "github-org"},
		{"permissions", "set", "--connection", "github-org", "--op", "github.repo.delete"},
		{"permissions", "set", "--connection", "github-org", "--inherit", "--read", "deny"},
		{"permissions", "set", "--connection", "github-org", "--high-risk-touch", "group"},
		{"permissions", "set", "--outward", "sometimes"},
		{"permissions", "set", "--steering", "sometimes"},
		{"permissions", "set", "--connection", "github-org", "--inherit", "--steering", "ask"},
		{"permissions", "set", "--unknown", "sometimes"},
		{"permissions", "set", "--sensitive", "sometimes"},
		{"permissions", "set", "--connection", "github-org", "--inherit", "--marked", "follow"},
	} {
		if r := h.run(args...); r.code != 2 {
			t.Errorf("%v: exit %d %s", args, r.code, r.err)
		}
	}
	if len(h.g.Perms.Puts) != puts {
		t.Fatal("a usage error saved settings")
	}
}

func TestPermissionsShowTable(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.tty = true
	r := h.run("permissions", "show")
	if r.code != 0 || !strings.Contains(r.out, "RISKY ACTIONS") || !strings.Contains(r.out, "STEERING") || !strings.Contains(r.out, "workspace") ||
		!strings.Contains(r.out, "trusted-writes") {
		t.Fatalf("table: %d %s %s", r.code, r.out, r.err)
	}
}

func TestConnectionCreateShortcut(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	r := h.run("connections", "create", "--group", "bgr_home", "--connector", "github", "--label", "gh", "--shortcut", "full-access")
	if r.code != 0 || len(h.g.Creates) != 1 || h.g.Creates[0].Shortcut == nil || *h.g.Creates[0].Shortcut != "full-access" {
		t.Fatalf("create: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("connections", "create", "--group", "bgr_home", "--connector", "github", "--label", "gh2", "--preset", "read-only"); r.code != 2 {
		t.Fatalf("--preset is gone: exit %d", r.code)
	}
}

// The passkey prompt prints everything the change loosens, however long: nothing is cut at the 500 characters the
// step-up options request carries.
func TestPermissionsSetPrintsEveryLooseningReason(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withGitHubAccount(h)
	h.g.Connections[0].Label = "github-org"
	h.g.StepUpAfter = 1
	args := []string{"permissions", "set", "--connection", "github-org"}
	var ids []string
	for i := range 12 {
		id := fmt.Sprintf("github.issue.op-%02d-%s", i, strings.Repeat("x", 40))
		ids = append(ids, id)
		args = append(args, "--op", id+"=allow")
	}
	r := h.run(args...)
	if r.code != 0 {
		t.Fatalf("set: %d %s %s", r.code, r.out, r.err)
	}
	_, prompt, ok := strings.Cut(r.err, "Confirm with your passkey: ")
	if !ok {
		t.Fatalf("no passkey prompt:\n%s", r.err)
	}
	prompt, _, _ = strings.Cut(prompt, "\n")
	if len([]rune(prompt)) <= 500 {
		t.Fatalf("the test needs a prompt over 500 characters: %d", len([]rune(prompt)))
	}
	for _, id := range ids {
		if !strings.Contains(prompt, "permissions for github@github-org: "+id+" is allowed") {
			t.Fatalf("prompt leaves out %s:\n%s", id, prompt)
		}
	}
}

// What agents may do can be chosen before the first connection: looser than the defaults with a passkey, tighter
// without one.
func TestPermissionsSetBeforeTheFirstConnection(t *testing.T) {
	for shortcut, touches := range map[string]int{"full-access": 1, "read-only": 0} {
		h := newHarness(t)
		h.loginAdmin()
		h.g.StepUpAfter = 1
		h.g.Perms.Fresh = true
		if r := h.run("permissions", "show"); r.code != 0 || r.json(t)["version"] != float64(0) || r.json(t)["shortcut"] != "trusted-writes" {
			t.Fatalf("show: %d %s %s", r.code, r.out, r.err)
		}
		r := h.run("permissions", "set", "--shortcut", shortcut)
		if r.code != 0 || r.json(t)["version"] != float64(1) || r.json(t)["shortcut"] != shortcut || len(h.g.StepUpRequests) != touches {
			t.Errorf("%s: %d %s %s, %d step-ups", shortcut, r.code, r.out, r.err, len(h.g.StepUpRequests))
		}
	}
}

// How far allow reaches goes with the shortcut: a value set before isn't sent along with a new one, for the workspace and
// for one connection, and a flag beside the shortcut is.
func TestShortcutSetsReach(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	h.g.Connections[0].Label = "work-github"
	for _, scope := range [][]string{nil, {"--connection", "work-github"}} {
		for _, args := range [][]string{{"--marked", "follow", "--unknown", "reads"}, {"--shortcut", "approve-writes", "--unknown", "reads"}} {
			if r := h.run(append(append([]string{"permissions", "set"}, args...), scope...)...); r.code != 0 {
				t.Fatalf("%v %v: %d %s %s", args, scope, r.code, r.out, r.err)
			}
		}
		put := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]
		marked, unknown := put.Marked, put.Unknown
		if scope != nil {
			svc := (*put.Services)[conID]
			marked, unknown = svc.Marked, svc.Unknown
		}
		if marked != nil || unknown == nil || *unknown != "reads" {
			t.Errorf("%v: %+v", scope, put)
		}
	}
}

// A change of the workspace's settings names the connections that keep their own values for what changed, a tightening too:
// they stay open.
func TestWorkspaceChangeNamesConnectionsWithOwnValues(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	chat := h.g.Connections[0]
	h.g.Connections[0].Label, chat.Label, chat.Id = "work-github", "chat", "con_chatchatchatchatchatchatch"
	h.g.Connections = append(h.g.Connections, chat)
	set := func(args ...string) string {
		t.Helper()
		r := h.run(append([]string{"permissions", "set"}, args...)...)
		if r.code != 0 {
			t.Fatalf("%v: %d %s", args, r.code, r.err)
		}
		return r.err
	}
	const line = "doesn't reach these connections where they have their own values: "
	if got := set("--shortcut", "approve-writes"); strings.Contains(got, line) {
		t.Errorf("no connection has its own: %s", got)
	}
	if got := set("--connection", "work-github", "--unknown", "allow") + set("--connection", "chat", "--outward", "allow"); strings.Contains(got, line) {
		t.Errorf("a connection's own change: %s", got)
	}
	for _, c := range []struct{ flag, value, want string }{
		{"--unknown", "deny", line + "work-github."}, {"--outward", "deny", line + "chat."}, {"--shortcut", "read-only", line + "chat, work-github."},
		{"--steering", "ask", ""}, {"--write", "deny", ""},
	} {
		got := set(c.flag, c.value)
		if c.want != "" && !strings.Contains(got, c.want) || c.want == "" && strings.Contains(got, line) {
			t.Errorf("%s %s: %s", c.flag, c.value, got)
		}
	}
}

// Settings that allow more than a connection's broker does say so with what opens it, and only then. Before the first account
// the command would keep the sign-in out of the browser, so it isn't named.
func TestLooserSettingsNameWhatTheBrokerHolds(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	const command = "kelso-broker ceiling apply --connection con_x --allow-changes"
	account, cmd := "1", command
	withConnection(h.g)
	read := gen.Ceiling{Access: "read", Ops: []string{"*"}, Raw: "deny", Mcp: "deny"}
	open := gen.Ceiling{Access: "read_write", Ops: []string{"*"}, Raw: "allow", Mcp: "allow"}
	c := &h.g.Connections[0]
	c.LocalCeilingCommand = &cmd
	loosen := func() string {
		t.Helper()
		if r := h.run("permissions", "set", "--shortcut", "read-only"); r.code != 0 || strings.Contains(r.err, "its broker") {
			t.Fatalf("tighten: %d %s", r.code, r.err)
		}
		r := h.run("permissions", "set", "--shortcut", "full-access")
		if r.code != 0 {
			t.Fatalf("loosen: %d %s", r.code, r.err)
		}
		return r.err
	}
	c.StoredCeiling, c.AccountId = &read, &account
	if got := loosen(); !strings.Contains(got, c.Label+": its broker still doesn't allow changes, requests kelso doesn't recognise, the service's own tools.") ||
		!strings.Contains(got, command) {
		t.Errorf("a broker that lets it read: %s", got)
	}
	c.AccountId = nil
	if got := loosen(); !strings.Contains(got, "Connect the account first") || strings.Contains(got, command) {
		t.Errorf("without an account: %s", got)
	}
	c.StoredCeiling, c.AccountId = &open, &account
	if got := loosen(); strings.Contains(got, "its broker") {
		t.Errorf("nothing held back: %s", got)
	}
}
