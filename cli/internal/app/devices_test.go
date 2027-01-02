package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/cli/internal/profile"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

func TestLoginSaysWhatWasGranted(t *testing.T) {
	h := newHarness(t)
	r := h.run("login", "--gateway", h.g.URL(), "--scope", "ops:read ops:write audit:read")
	if r.code != 0 || !strings.Contains(r.err, "Granted: ops:read ops:write") || !strings.Contains(r.err, "Not granted: audit:read") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestDevicesListAndRevoke(t *testing.T) {
	h := newHarness(t)
	dev, unreadable := "dev_bbbbbbbbbbbbbbbbbbbbbbbbbb", true
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: dev, Kind: gen.SignedInDeviceKindDevice, Name: "laptop", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
		{Id: "agt_cccccccccccccccccccccccccc", Kind: gen.SignedInDeviceKindAgent, Name: "triage", Parent: &dev, Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now(),
			LimitsUnreadable: &unreadable},
	}
	h.login()
	if r := h.run("devices", "list"); r.code != 4 || !strings.Contains(r.err, "insufficient_scope") {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}
	h.loginAdmin()
	r := h.run("devices", "list")
	if r.code != 0 || !strings.Contains(r.out, "laptop") || !strings.Contains(r.out, "triage") ||
		!strings.Contains(r.err, "triage (agt_cccccccccccccccccccccccccc): the gateway doesn't know the limits") || strings.Contains(r.err, "laptop") {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("devices", "revoke", dev); r.code != 0 || len(h.g.SignedIn) != 0 {
		t.Fatalf("revoke: %d %s (left %d)", r.code, r.err, len(h.g.SignedIn))
	}
	if r := h.run("devices", "revoke", dev); r.code == 0 {
		t.Fatal("revoked twice")
	}
}

// The list says what each can reach and what it may do there. A limit that doesn't show would read as full access.
func TestDevicesListNamesConnectionsAndLimits(t *testing.T) {
	h := newHarness(t)
	h.tty = true
	a, b := "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	agent := func(name string, connections []string, may *gen.ConnectionRights) gen.SignedInDevice {
		d := gen.SignedInDevice{Id: "agt_" + strings.Repeat(name[:1], 26), Kind: gen.SignedInDeviceKindAgent, Name: name, Level: gen.Standard, Scopes: []string{"ops:read"},
			CreatedAt: time.Now(), ConnectionLabels: &map[string]string{a: "slack-a"}, May: may}
		if connections != nil {
			d.Connections = &connections
		}
		return d
	}
	h.g.SignedIn = []gen.SignedInDevice{agent("free", nil, nil), agent("empty", []string{}, nil),
		agent("half", []string{a, b}, &gen.ConnectionRights{a: {"read", "write"}, b: {}})}
	h.loginAdmin()
	r := h.run("devices", "list")
	want := map[string]string{"free": "all, later ones too", "empty": "none", "half": "slack-a (only reads, writes), " + b + " (may do nothing)"}
	for _, line := range strings.Split(strings.TrimSpace(r.out), "\n") {
		for name, says := range want {
			if strings.Contains(line, " "+name+" ") && strings.HasSuffix(strings.TrimSpace(line), says) {
				delete(want, name)
			}
		}
	}
	if r.code != 0 || len(want) != 0 {
		t.Fatalf("missing %v in %d\n%s%s", want, r.code, r.out, r.err)
	}
	if r := h.run("devices", "list", "--json"); r.code != 0 || strings.Contains(r.out, "reaches") || !strings.Contains(r.out, `"may"`) {
		t.Fatalf("--json: %d %s", r.code, r.out)
	}
}

// An agent that works rarely is kept from the CLI: once, until its person ends it (with a confirmation), and back. Without the
// top level nothing changes, and a holder without an access of its own is an error, not a success that kept nothing.
func TestDevicesKeep(t *testing.T) {
	h := newHarness(t)
	agt, lent := "agt_cccccccccccccccccccccccccc", "agt_dddddddddddddddddddddddddd"
	soon := time.Now().Add(48 * time.Hour)
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: agt, Kind: gen.SignedInDeviceKindAgent, Name: "nightly", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now(),
			Access: &gen.AccessEnd{EndsAt: &soon, UnlessUsed: true, Soon: true}},
		{Id: lent, Kind: gen.SignedInDeviceKindAgent, Name: "lent", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
	}
	h.login()
	if r := h.run("devices", "keep", agt); r.code != 4 || !h.g.SignedIn[0].Access.Soon {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}
	h.loginAdmin()
	if r := h.run("devices", "keep", agt); r.code != 0 || !strings.Contains(r.err, "unless it is used before") || h.g.SignedIn[0].Access.Soon {
		t.Fatalf("once: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "keep", agt, "--until-ended"); r.code != 0 || !strings.Contains(r.err, "until you end it") || !h.g.SignedIn[0].Access.UntilEnded {
		t.Fatalf("until ended: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "keep", agt, "--while-used"); r.code != 0 || h.g.SignedIn[0].Access.UntilEnded {
		t.Fatalf("while used: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "keep", agt, "--while-used", "--until-ended"); r.code != 2 {
		t.Fatalf("both: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "keep", lent); r.code == 0 {
		t.Fatal("kept an agent that is only lent")
	}
	if r := h.run("devices", "keep", agt, "--without-end"); r.code == 0 {
		t.Fatal("took an end off that nobody chose")
	}
	yes := true
	h.g.SignedIn[0].Access = &gen.AccessEnd{EndsAt: &soon, Chosen: &yes}
	if r := h.run("devices", "keep", agt, "--until-ended", "--without-end"); r.code != 2 || h.g.SignedIn[0].Access.Chosen == nil {
		t.Fatalf("two wishes at once: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "keep", agt, "--without-end"); r.code != 0 || !strings.Contains(r.err, "unless it is used before") ||
		h.g.SignedIn[0].Access.Chosen != nil {
		t.Fatalf("without the end: %d %s", r.code, r.err)
	}
}

// A person at a terminal hears once a day which access ends soon, and how to keep it or what to do after a fixed end. A script
// hears nothing, and the command's own output stays as it was. A look that found nothing isn't a notice: an access that gets near
// its end on the same day is still named in time.
func TestTheCLINoticesAnAccessThatEndsSoon(t *testing.T) {
	h := newHarness(t)
	agt, once := "agt_cccccccccccccccccccccccccc", "agt_dddddddddddddddddddddddddd"
	app, laptop := "app_eeeeeeeeeeeeeeeeeeeeeeeeee", "dev_ffffffffffffffffffffffffff"
	at := time.Now().Add(6 * 24 * time.Hour)
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: agt, Kind: gen.SignedInDeviceKindAgent, Name: "quarterly", Access: &gen.AccessEnd{EndsAt: &at, UnlessUsed: true, Soon: true}},
		{Id: once, Kind: gen.SignedInDeviceKindAgent, Name: "one-job", Access: &gen.AccessEnd{EndsAt: &at, Soon: true, LimitedBy: new(gen.AccessEndLimitedByOperator)}},
	}
	held := h.g.SignedIn
	h.g.SignedIn = nil
	h.login()
	cmd := []string{"whoami"}
	saw := func(looked, shown time.Duration) { // as if the CLI had looked, and named quarterly, that long ago
		t.Helper()
		at := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format(time.RFC3339) }
		if err := os.WriteFile(filepath.Join(h.dir, config.NoticeFile),
			fmt.Appendf(nil, `{"looked":%q,"shown":{%q:%q}}`, at(looked), agt, at(shown)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if r := h.run(cmd...); r.code != 0 || strings.Contains(r.err, "Notice") {
		t.Fatalf("without a terminal: %d %s", r.code, r.err)
	}
	h.tty = true
	if r := h.run(cmd...); r.code != 0 || strings.Contains(r.err, "Notice") {
		t.Fatalf("nothing ends soon: %d %s", r.code, r.err)
	}
	if b, err := os.ReadFile(filepath.Join(h.dir, config.NoticeFile)); err != nil || strings.Contains(string(b), "failed") {
		t.Fatalf("a look that found nothing counts as failed: %s %v", b, err)
	}
	h.g.SignedIn = held
	saw(6*time.Minute, 48*time.Hour)
	r := h.run(cmd...)
	if r.code != 0 || !strings.Contains(r.err, "the access of quarterly ends at") || !strings.Contains(r.err, "kelso devices keep "+agt) ||
		!strings.Contains(r.err, "the access of one-job ends at") || strings.Contains(r.err, "kelso devices keep "+once) ||
		!strings.Contains(r.err, h.g.URL()+"/connect") || !strings.Contains(r.err, "admin access-limits show") || strings.Contains(r.out, "Notice") {
		t.Fatalf("at a terminal: %d %s\n%s", r.code, r.err, r.out)
	}
	if r := h.run(cmd...); r.code != 0 || strings.Contains(r.err, "Notice") {
		t.Fatalf("again on the same day: %d %s", r.code, r.err)
	}
	h.g.SignedIn = append(held, gen.SignedInDevice{Id: app, Kind: gen.SignedInDeviceKindAgent, Name: "board", Access: &gen.AccessEnd{EndsAt: &at, Soon: true}},
		gen.SignedInDevice{Id: laptop, Kind: gen.SignedInDeviceKindDevice, Name: "laptop", Access: &gen.AccessEnd{EndsAt: &at, Soon: true}})
	saw(6*time.Minute, time.Hour)
	if r := h.run(cmd...); r.code != 0 || strings.Contains(r.err, "quarterly") || !strings.Contains(r.err, "connect the app again") ||
		!strings.Contains(r.err, "kelso login, on that device") {
		t.Fatalf("others an hour later: %d %s", r.code, r.err)
	}
	saw(6*time.Minute, 25*time.Hour)
	if r := h.run(cmd...); r.code != 0 || !strings.Contains(r.err, "quarterly") {
		t.Fatalf("a day later: %d %s", r.code, r.err)
	}
}

// Under a limit of the workspace the notice says how often the access has to be used from now on, promises no keeping "until you end
// it", and names the workspace, not whoever runs kelso.
func TestTheNoticeOfAWorkspacesLimit(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	at, workspace := time.Now().Add(6*24*time.Hour), new(gen.AccessEndLimitedByWorkspace)
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: "agt_cccccccccccccccccccccccccc", Kind: gen.SignedInDeviceKindAgent, Name: "monthly",
			Access: &gen.AccessEnd{EndsAt: &at, UnlessUsed: true, Soon: true, UntilEnded: true, LimitedBy: workspace, IdleLimitS: new(int64(10 * 86400))}},
		{Id: "agt_dddddddddddddddddddddddddd", Kind: gen.SignedInDeviceKindAgent, Name: "old",
			Access: &gen.AccessEnd{EndsAt: &at, Soon: true, LimitedBy: workspace}},
	}
	r := h.run("whoami")
	for _, want := range []string{"your workspace ends an access after 10 days without use", "It has to be used that often from then on",
		"the longest time your workspace allows"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("no %q in %s", want, r.err)
		}
	}
	if strings.Contains(r.err, "--until-ended") || strings.Contains(r.err, "access-limits show") {
		t.Errorf("a way that doesn't help: %s", r.err)
	}
}

// What ended by itself is said once, with the reason and the way on: not again a day later, and again when the holder's next
// access has ended too.
func TestTheCLISaysOnceWhatEnded(t *testing.T) {
	h := newHarness(t)
	at := time.Now().Add(-3 * 24 * time.Hour).UTC().Truncate(time.Second)
	var ended []gen.EndedAccess
	for _, name := range []string{"quarterly", "one-job", "third", "fourth"} {
		ended = append(ended, gen.EndedAccess{Holder: "agt_" + name, Name: name, EndedAt: at, Reason: gen.EndedAccessReasonAuthorizationInactive})
	}
	ended[1].Reason = gen.EndedAccessReasonAuthorizationExpired
	h.g.Ended = &ended
	h.login()
	h.tty = true
	look := func() result {
		t.Helper()
		r := h.run("whoami")
		if r.code != 0 || strings.Contains(r.out, "Notice") {
			t.Fatalf("%d %s\n%s", r.code, r.err, r.out)
		}
		return r
	}
	again := func() { // the same state, looked and shown two days ago
		t.Helper()
		f := filepath.Join(h.dir, config.NoticeFile)
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		day := func(ago time.Duration) string { return time.Now().UTC().Add(-ago).Format("2006-01-02") }
		if err := os.WriteFile(f, []byte(strings.ReplaceAll(string(b), day(0), day(48*time.Hour))), 0o600); err != nil { //nolint:gosec // G703: a file in the test's own directory
			t.Fatal(err)
		}
	}
	r := look()
	if !strings.Contains(r.err, "the access of quarterly ended at") || !strings.Contains(r.err, "it wasn't used for a while") ||
		!strings.Contains(r.err, "the access of one-job ended at") || !strings.Contains(r.err, "a chosen end or the longest time") ||
		!strings.Contains(r.err, h.g.URL()+"/connect") || strings.Contains(r.err, "fourth") || !strings.Contains(r.err, "that ended: 1.") {
		t.Fatalf("what ended: %s", r.err)
	}
	again()
	if r := look(); strings.Contains(r.err, "Notice") {
		t.Fatalf("two days later: %s", r.err)
	}
	again()
	ended[0].EndedAt = at.Add(24 * time.Hour)
	if r := look(); !strings.Contains(r.err, "quarterly") || strings.Contains(r.err, "one-job") {
		t.Fatalf("after another end: %s", r.err)
	}
}

// Whoever is asked about an agent of the workspace from now on, or no longer, hears it once. What didn't change lately says nothing.
func TestTheCLISaysOnceWhoIsAskedAboutAnAgent(t *testing.T) {
	h := newHarness(t)
	at := time.Now().Add(-72 * time.Hour) // not today: the test moves today's dates in the notice file
	h.g.AskedAbout = &[]gen.AskedAbout{{Agent: "agt_new", Name: "nightly", ChangedAt: &at}, {Agent: "agt_was", Name: "digest", ChangedAt: &at, Instead: new("Ada")},
		{Agent: "agt_old", Name: "reports"}}
	h.login()
	h.tty = true
	r := h.run("whoami")
	if r.code != 0 || !strings.Contains(r.err, "you are the person to ask about the agent nightly of the workspace now") ||
		!strings.Contains(r.err, "people ask Ada about the agent digest of the workspace now, no longer you") || strings.Contains(r.err, "reports") || strings.Contains(r.out, "Notice") {
		t.Fatalf("first: %d %s\n%s", r.code, r.err, r.out)
	}
	f := filepath.Join(h.dir, config.NoticeFile)
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	day := func(ago time.Duration) string { return time.Now().UTC().Add(-ago).Format("2006-01-02") }
	if err := os.WriteFile(f, []byte(strings.ReplaceAll(string(b), day(0), day(48*time.Hour))), 0o600); err != nil { //nolint:gosec // G703: a file in the test's own directory
		t.Fatal(err)
	}
	if r := h.run("whoami"); r.code != 0 || strings.Contains(r.err, "Notice") {
		t.Fatalf("two days later: %d %s", r.code, r.err)
	}
	again := at.Add(30 * time.Minute) // replaced and named again between two looks
	(*h.g.AskedAbout)[0].ChangedAt = &again
	if b, err = os.ReadFile(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(strings.ReplaceAll(string(b), day(0), day(48*time.Hour))), 0o600); err != nil { //nolint:gosec // G703: a file in the test's own directory
		t.Fatal(err)
	}
	if r := h.run("whoami"); !strings.Contains(r.err, "the agent nightly") || strings.Contains(r.err, "digest") {
		t.Fatalf("named again: %s", r.err)
	}
}

// An agent of the workspace isn't anybody's to make again on Connect: its owners and admins give it a new key.
func TestTheWayOnForAnAgentOfTheWorkspace(t *testing.T) {
	h := newHarness(t)
	h.g.Ended = &[]gen.EndedAccess{{Holder: "agt_nightly", Name: "nightly", EndedAt: time.Now().Add(-time.Hour), Reason: gen.EndedAccessReasonAuthorizationInactive, OfWorkspace: new(true)}}
	h.login()
	h.tty = true
	if r := h.run("whoami"); r.code != 0 || !strings.Contains(r.err, "kelso team agent key agt_nightly") || strings.Contains(r.err, "/connect") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// A new key before an end that use doesn't move stops an agent of the workspace and keeps the end, so it isn't the advice there.
func TestAnAgentOfTheWorkspaceNearItsEnd(t *testing.T) {
	h := newHarness(t)
	at := time.Now().Add(24 * time.Hour)
	h.g.EndingShared = []gen.EndingAccess{{Holder: "agt_chosen", Name: "chosen", OfWorkspace: new(true), Access: gen.AccessEnd{EndsAt: &at, Soon: true, Chosen: new(true)}},
		{Holder: "agt_longest", Name: "longest", OfWorkspace: new(true), Access: gen.AccessEnd{EndsAt: &at, Soon: true}}}
	h.login()
	h.tty = true
	r := h.run("whoami")
	if r.code != 0 || !strings.Contains(r.err, "kelso devices keep agt_chosen --without-end") || strings.Contains(r.err, "agent key agt_chosen") ||
		!strings.Contains(r.err, "once it has ended, not before, ") || !strings.Contains(r.err, "kelso team agent key agt_longest") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// Agents set up on one day end on one day. The person hears the nearest three and how many more, once a day like the others, so
// the result of their command stays in sight.
func TestManyAccessesThatEndSoonAreOneShortNotice(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	for i := range 20 {
		at := time.Now().Add(time.Duration(24+i) * time.Hour)
		h.g.SignedIn = append(h.g.SignedIn, gen.SignedInDevice{Id: "agt_" + strings.Repeat(string(rune('a'+i)), 26), Kind: gen.SignedInDeviceKindAgent,
			Name: fmt.Sprintf("agent-%02d", i), Access: &gen.AccessEnd{EndsAt: &at, UnlessUsed: true, Soon: true}})
	}
	r := h.run("whoami")
	if r.code != 0 || !strings.Contains(r.err, "agent-02") || strings.Contains(r.err, "agent-03") ||
		!strings.Contains(r.err, "accesses that end soon: 17.") || !strings.Contains(r.err, h.g.URL()+"/devices") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	b, err := os.ReadFile(filepath.Join(h.dir, config.NoticeFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range h.g.SignedIn { // what is recorded as told says nothing for a day
		if !strings.Contains(string(b), d.Id) {
			t.Errorf("%s isn't recorded as told, so the next command names others", d.Name)
		}
	}
}

// The statement that no AI agent is behind a CLI is made with a confirmation and taken back without one; an agent can't have it.
func TestDevicesWithoutAgent(t *testing.T) {
	h := newHarness(t)
	dev, agt := "dev_cccccccccccccccccccccccccc", "agt_cccccccccccccccccccccccccc"
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: dev, Kind: gen.SignedInDeviceKindDevice, Name: "nightly", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
		{Id: agt, Kind: gen.SignedInDeviceKindAgent, Name: "helper", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
	}
	h.login()
	if r := h.run("devices", "without-agent", dev); r.code != 4 || h.g.SignedIn[0].WithoutAgentAt != nil {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}
	h.loginAdmin()
	steps := len(h.g.StepUpRequests)
	if r := h.run("devices", "without-agent", dev); r.code != 0 || h.g.SignedIn[0].WithoutAgentAt == nil || len(h.g.StepUpRequests) != steps+1 {
		t.Fatalf("stated: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "without-agent", dev, "--off"); r.code != 0 || h.g.SignedIn[0].WithoutAgentAt != nil || len(h.g.StepUpRequests) != steps+1 {
		t.Fatalf("taken back: %d %s", r.code, r.err)
	}
	if r := h.run("devices", "without-agent", agt); r.code == 0 {
		t.Fatal("stated of an agent")
	}
}

func loginFileFor(t *testing.T, h *harness, identity string, refresh map[string]string) string {
	t.Helper()
	return loginFileAt(t, h.g.URL(), identity, refresh)
}

func loginFileAt(t *testing.T, gateway, identity string, refresh map[string]string) string {
	t.Helper()
	k, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	f := map[string]any{"format": agentLoginFormat, "gateway": gateway, "agent": map[string]string{"id": "agt_dddddddddddddddddddddddddd", "name": "triage"},
		"key": base64.RawURLEncoding.EncodeToString(der), "refresh_tokens": refresh, "scopes": []string{"ops:read"},
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if identity != "" {
		f["gateway_identity"] = identity
	}
	b, _ := json.Marshal(f)
	p := filepath.Join(t.TempDir(), "login.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAgentImport(t *testing.T) {
	h := newHarness(t)
	file := loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/v1": "kelso_rt_api", "/mcp": "kelso_rt_mcp"})
	out := filepath.Join(t.TempDir(), "agent")
	r := h.run("agent", "import", file, "--out", out)
	if r.code != 0 || !strings.Contains(r.err, "Delete "+file) {
		t.Fatalf("import: %d %s", r.code, r.err)
	}
	st := config.Store{Dir: out}
	cfg, err := st.Load()
	if err != nil || cfg.GatewayIdentity != h.g.Fingerprint() || cfg.Gateway == "" {
		t.Fatalf("%+v %v", cfg, err)
	}
	toks, err := st.Tokens().Load(t.Context())
	if err != nil || toks.Refresh != "kelso_rt_api" || toks.Exchanged[kelso.ResourceMCP] != "kelso_rt_mcp" {
		t.Fatalf("%+v %v", toks, err)
	}
	if _, err := (config.FileKeystore{S: st}).Load(); err != nil {
		t.Fatalf("key: %v", err)
	}
	// Not twice into the same directory.
	if r := h.run("agent", "import", file, "--out", out); r.code == 0 {
		t.Fatal("imported over a login")
	}
	// A file without an identity needs one from the flag or this CLI's pin; one that disagrees is refused.
	bare := loginFileFor(t, h, "", map[string]string{"/mcp": "kelso_rt_mcp"})
	if r := h.run("agent", "import", bare, "--out", filepath.Join(t.TempDir(), "a")); r.code != 2 {
		t.Fatalf("no identity: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "import", bare, "--out", filepath.Join(t.TempDir(), "b"), "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
		t.Fatalf("identity from the flag: %d %s", r.code, r.err)
	}
	// A login without a chosen end has no date, not one in the year 1.
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	delete(f, "expires_at")
	if b, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	r = h.run("agent", "import", writeFile(t, "endless.json", string(b)), "--out", filepath.Join(t.TempDir(), "e"), "--json")
	if r.code != 0 || strings.Contains(r.out, "expires_at") || !strings.Contains(r.out, "config_dir") {
		t.Fatalf("without a chosen end: %d %s\n%s", r.code, r.err, r.out)
	}
	other := "kelso-gw:" + strings.Repeat("a", 52)
	if r := h.run("agent", "import", file, "--out", filepath.Join(t.TempDir(), "c"), "--gateway-identity", other); r.code != 4 || !strings.Contains(r.err, "differs") {
		t.Fatalf("mismatch: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "import", writeFile(t, "x.json", `{"format":"other"}`), "--out", filepath.Join(t.TempDir(), "d")); r.code != 2 {
		t.Fatalf("wrong format: %d %s", r.code, r.err)
	}
}

// withoutASignIn gives the commands an empty home directory, where nobody has signed in, and makes it the working directory.
func (h *harness) withoutASignIn() (string, profile.Paths) {
	h.t.Helper()
	home := h.t.TempDir()
	h.envs = map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "KELSO_CONFIG_DIR": ""}
	if err := os.Chmod(home, 0o700); err != nil { //nolint:gosec // G302: a directory, private to its user
		h.t.Fatal(err)
	}
	h.t.Chdir(home)
	paths, err := profile.PathsFor(func(k string) string { return h.envs[k] })
	if err != nil {
		h.t.Fatal(err)
	}
	return home, paths
}

// The machine where an agent runs often has no kelso sign-in, and the page says to import the login there.
func TestAgentImportWithoutASignIn(t *testing.T) {
	h := newHarness(t)
	home, paths := h.withoutASignIn()
	refresh := map[string]string{"/v1": "kelso_rt_api", "/mcp": "kelso_rt_mcp"}
	file := loginFileFor(t, h, h.g.Fingerprint(), refresh)
	// The working directory is no sign-in's own directory either.
	if r := h.run("agent", "import", file, "--out", home); r.code != 0 {
		t.Fatalf("import: %d %s", r.code, r.err)
	}
	cfg, err := config.Store{Dir: home}.Load()
	if err != nil || cfg.GatewayIdentity != h.g.Fingerprint() || cfg.TLSBindingOnly {
		t.Fatalf("%+v %v", cfg, err)
	}
	if _, err := os.Stat(paths.Config); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the import made a profile: %v", err)
	}
	// Without another sign-in to copy it from, the trust in a private CA's gateway comes from the flag, and needs the identity.
	plain := loginFileAt(t, "http://127.0.0.1:1", h.g.Fingerprint(), refresh)
	if r := h.run("agent", "import", plain, "--out", filepath.Join(home, "plain"), "--tls-binding-only"); r.code != 2 {
		t.Fatalf("the flag on an http gateway: %d %s", r.code, r.err)
	}
	const private = "https://kelso.example.test"
	out := filepath.Join(home, "private")
	if r := h.run("agent", "import", loginFileAt(t, private, h.g.Fingerprint(), refresh), "--out", out, "--tls-binding-only"); r.code != 0 {
		t.Fatalf("a private CA: %d %s", r.code, r.err)
	}
	if cfg, err := (config.Store{Dir: out}).Load(); err != nil || !cfg.TLSBindingOnly || cfg.GatewayIdentity != h.g.Fingerprint() {
		t.Fatalf("%+v %v", cfg, err)
	}
	if r := h.run("agent", "import", loginFileAt(t, private, "", refresh), "--out", filepath.Join(home, "bare"), "--tls-binding-only"); r.code != 2 {
		t.Fatalf("the flag without an identity: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "import", file, "--out", filepath.Join(paths.UserDir, "x")); r.code != 2 {
		t.Fatalf("inside the user's config: %d %s", r.code, r.err)
	}
	// Other problems with the configuration still stop it.
	if err := os.MkdirAll(paths.UserDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte("nonsense ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.run("agent", "import", file, "--out", filepath.Join(home, "broken")); r.code == 0 {
		t.Fatal("imported beside a configuration that can't be read")
	}
}

// An agent, whose commands have no terminal, hears once a day that its own access ends and what its person can do, beside a result
// that stays as it was. It isn't told of an end that its work moves, and it doesn't ask with each command.
func TestAnAgentHearsThatItsAccessEnds(t *testing.T) {
	h := newHarness(t)
	h.login()
	at := time.Now().Add(48 * time.Hour)
	h.g.AgentAccess = &gen.AccessEnd{EndsAt: &at, Soon: true, UnlessUsed: true}
	list := func() result {
		t.Helper()
		r := h.run("agent", "list", "--json")
		if r.code != 0 || !json.Valid([]byte(r.out)) {
			t.Fatalf("%d %s\n%s", r.code, r.err, r.out)
		}
		return r
	}
	state := func(looked, told time.Duration) {
		t.Helper()
		at := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format(time.RFC3339) }
		if err := os.WriteFile(filepath.Join(h.dir, config.NoticeFile),
			fmt.Appendf(nil, `{"looked":%q,"own_looked":%q,"own_told":%q}`, at(0), at(looked), at(told)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state(2*time.Hour, 48*time.Hour)
	if r := list(); strings.Contains(r.err, "Notice") || h.g.Looks != 1 {
		t.Fatalf("an end that use moves: %s after %d looks", r.err, h.g.Looks)
	}
	h.g.AgentAccess.UnlessUsed = false
	if r := list(); strings.Contains(r.err, "Notice") || h.g.Looks != 1 {
		t.Fatalf("it asks with each command: %s after %d looks", r.err, h.g.Looks)
	}
	state(2*time.Hour, 48*time.Hour)
	if r := list(); !strings.Contains(r.err, "this access to kelso ends at") || !strings.Contains(r.err, h.g.URL()+"/connect") {
		t.Fatalf("near its end: %s", r.err)
	}
	h.g.AgentChain = &[]string{"agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"} // an agent of the workspace: nobody makes it again on Connect
	state(2*time.Hour, 48*time.Hour)
	if r := list(); !strings.Contains(r.err, "once it has ended, not before, ") || !strings.Contains(r.err, "kelso team agent key agt_aaaaaaaaaaaaaaaaaaaaaaaaaa") || strings.Contains(r.err, "/connect") {
		t.Fatalf("an agent of the workspace near a maximum: %s", r.err)
	}
	h.g.AgentAccess.Chosen = new(true) // a new key would stop it and keep this end
	state(2*time.Hour, 48*time.Hour)
	if r := list(); !strings.Contains(r.err, "kelso devices keep agt_aaaaaaaaaaaaaaaaaaaaaaaaaa --without-end") || strings.Contains(r.err, "agent key") {
		t.Fatalf("an agent of the workspace near its chosen end: %s", r.err)
	}
	state(2*time.Hour, 23*time.Hour)
	if r := list(); strings.Contains(r.err, "Notice") || h.g.Looks != 4 {
		t.Fatalf("again on the same day: %s after %d looks", r.err, h.g.Looks)
	}
	h.g.AgentAccess, h.g.AgentChain = nil, nil
	state(2*time.Hour, 48*time.Hour)
	h.g.SignedIn = []gen.SignedInDevice{{Id: "agt_cccccccccccccccccccccccccc", Name: "quarterly", Access: &gen.AccessEnd{EndsAt: &at, Soon: true}}}
	if r := list(); strings.Contains(r.err, "Notice") {
		t.Fatalf("a person's script: %s", r.err)
	}
}

// TestAgentImportWarnsOfAReadableFile: the login file holds a key and tokens, so one that other users of the host
// can read is imported with a warning.
func TestAgentImportWarnsOfAReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits")
	}
	h := newHarness(t)
	file := loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/mcp": "kelso_rt_mcp"})
	for mode, warns := range map[os.FileMode]bool{0o600: false, 0o640: true, 0o604: true} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		r := h.run("agent", "import", file, "--out", filepath.Join(t.TempDir(), "agent"))
		if r.code != 0 || strings.Contains(r.err, "other users") != warns {
			t.Errorf("%o: %d %s", mode, r.code, r.err)
		}
	}
}
