package filter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/markers"
)

// contentFilter is the gateway's ContentFilter port (gateway/internal/core/ports.go), restated because screen
// never imports gateway code. GW asserts the real interface.
type contentFilter interface {
	FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fieldMap screen.FieldMap,
		output []byte) (screen.FilteredOutput, screen.Screening)
}

var _ contentFilter = (*filter.Filter)(nil)

var issueFM = screen.FieldMap{
	FreeText: []string{"items[*].title", "items[*].body"},
	Authors:  map[string]string{"items[*].body": "items[*].user.login", "items[*].title": "items[*].user.login"},
	PII:      map[string]string{"items[*].email": "email"},
	Scope:    map[string]string{"repo": "items[*].repo"},
}

func issues(bodies ...string) []byte {
	var items []map[string]any
	for i, b := range bodies {
		items = append(items, map[string]any{"id": i + 1, "title": "Issue", "body": b, "repo": "acme/api",
			"user": map[string]any{"login": "octo"}, "email": "octo@example.com"})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

func conn(rules ...screen.DataRule) screen.Connection {
	return screen.Connection{ID: "con_gh", Label: "github-org", Connector: "github", Mode: "enforce", Rules: rules}
}

func runOp(t *testing.T, c screen.Connection, op screen.Op, fm screen.FieldMap, out []byte) filter.Result {
	t.Helper()
	return runWith(t, &filter.Filter{}, c, op, fm, out)
}

func runWith(t *testing.T, f *filter.Filter, c screen.Connection, op screen.Op, fm screen.FieldMap, out []byte) filter.Result {
	t.Helper()
	f.Rand = nil
	r := f.Run(context.Background(), c, op, fm, out)
	if !json.Valid(r.Response.JSON) || !json.Valid(r.Log) {
		t.Fatalf("not JSON: %s / %s", r.Response.JSON, r.Log)
	}
	return r
}

var agentOp = screen.Op{ID: "github.issue.list", Version: 1, PrincipalKind: "agent"}

func body(t *testing.T, r filter.Result, i int) string {
	t.Helper()
	var v struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Response.JSON, &v); err != nil {
		t.Fatal(err)
	}
	s, _ := v.Items[i]["body"].(string)
	return s
}

func TestCanariesNeverSurvive(t *testing.T) {
	texts := []string{
		"my token is " + canary.GitHubPAT("a") + " please rotate",
		"oauth: " + canary.GitHubOAuth("b"),
		"SLACK_BOT_TOKEN=" + canary.SlackBot("c") + "\nSLACK_USER=" + canary.SlackUser("d"),
		"curl -H 'Authorization: Bearer " + canary.GoogleAccess("e") + "'",
		`{"refresh_token": "` + canary.Refresh("f") + `", "client_secret": "` + canary.ClientSecret("g") + `"}`,
		"api_key: " + canary.New("h"),
		"<p>password=<b>" + canary.New("i") + "</b></p>",
		"tok\u200ben " + canary.GitHubPAT("j"), // hidden character before the token
		"-----BEGIN PRIVATE KEY-----\n" + canary.New("k") + "\n-----END PRIVATE KEY-----",
	}
	// in free text, in an unmapped long string, and with withhold instead of drop
	withhold := screen.DataRule{Name: "withhold-secrets", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindSecret}},
		Action: screen.ActionWithhold}
	for _, c := range []screen.Connection{conn(), conn(withhold)} {
		out := issues(texts...)
		r := runOp(t, c, agentOp, issueFM, out)
		canary.AssertAbsent(t, "filtered output", r.Response.JSON)
		canary.AssertAbsent(t, "log rendering", r.Log)
		sc, _ := json.Marshal(r.Screening)
		canary.AssertAbsent(t, "screening block", sc)
		mk, _ := json.Marshal(r.Response.Markers)
		canary.AssertAbsent(t, "markers", mk)
		for _, w := range r.Response.Withheld {
			canary.AssertAbsent(t, "withheld path and reason", []byte(w.Path+w.Reason+w.ID))
		}
		// unmapped: the same texts under a key the map doesn't name
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		m["notes"] = strings.Join(texts, " ")
		b, _ := json.Marshal(m)
		r = runOp(t, c, agentOp, issueFM, b)
		canary.AssertAbsent(t, "unmapped long string", r.Response.JSON)
	}
}

func TestWithholdAndRelease(t *testing.T) {
	rule := screen.DataRule{Name: "withhold-links", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindAuthLink}},
		Action: screen.ActionWithhold}
	link := "https://shop.example.net/account/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D"
	// The default rules drop auth links, and drop is more restrictive than withhold; without them withhold applies.
	if r := runOp(t, conn(rule), agentOp, issueFM, issues("Reset: "+link+" ok")); len(r.Response.Withheld) != 0 {
		t.Fatalf("withhold beat the default drop: %+v", r.Response.Withheld)
	}
	r := runWith(t, &filter.Filter{Defaults: []screen.DataRule{}}, conn(rule), agentOp, issueFM, issues("Reset: "+link+" ok"))
	got := body(t, r, 0)
	if len(r.Response.Withheld) != 1 || string(r.Response.Withheld[0].Value) != link {
		t.Fatalf("withheld = %+v", r.Response.Withheld)
	}
	id := r.Response.Withheld[0].ID
	if want := "Reset: [kelso:withheld auth-link " + id + "] ok"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if r.Response.Markers[0].ID != id || r.Response.Withheld[0].Path != "items[0].body" {
		t.Fatalf("markers %+v", r.Response.Markers)
	}
	if !strings.Contains(string(r.Log), "[kelso:withheld auth-link "+id+"]") || strings.Contains(string(r.Log), "Zk3q9") {
		t.Fatalf("log = %s", r.Log)
	}
}

func TestValueRuleWholeItemAndField(t *testing.T) {
	fm := screen.FieldMap{
		FreeText: []string{"items[*].subject", "items[*].body"},
		Item:     &manifest.ItemMap{Path: "items[*]", Sender: "from", Subject: "subject", Keep: []string{"from", "date"}, Fields: map[string]string{"body": "body"}},
	}
	out := []byte(`{"items":[
		{"from":"x@bank.example","date":"d1","subject":"Statement","body":"Your balance","headers":[{"name":"From","value":"x@bank.example"}]},
		{"from":"bob@example.com","date":"d2","subject":"Hi","body":"lunch?","headers":[{"name":"From","value":"bob@example.com"}]}]}`)
	rules := []screen.DataRule{
		// the design's example of a value rule
		{Name: "bank", Match: screen.Match{Path: "items[*].headers[name=From].value", Value: &screen.ValueMatch{Glob: "*@bank.example"}},
			Action: screen.ActionDrop, Unit: screen.UnitItem},
		{Name: "no-lunch", Match: screen.Match{Path: "items[*].body", Value: &screen.ValueMatch{Regex: `lunch`}}, Action: screen.ActionDrop},
	}
	r := runOp(t, conn(rules...), screen.Op{ID: "google.message.list", PrincipalKind: "agent"}, fm, out)
	var v struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(r.Response.JSON, &v)
	if v.Items[0]["subject"] != "[kelso:removed rule:bank]" || v.Items[0]["from"] != "x@bank.example" || v.Items[0]["headers"] != nil {
		t.Errorf("item 0 = %v", v.Items[0])
	}
	if v.Items[1]["body"] != "[kelso:removed rule:no-lunch]" || v.Items[1]["subject"] != "Hi" {
		t.Errorf("item 1 = %v", v.Items[1])
	}
}

func TestMaskPIIAndMarkerKind(t *testing.T) {
	rules := []screen.DataRule{
		{Name: "cards", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindCard}}, Action: screen.ActionMask},
		{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionMask, Marker: "kind"},
		{Name: "flag-phones", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindPhone}}, Action: screen.ActionFlag},
	}
	r := runOp(t, conn(rules...), agentOp, issueFM, issues("card 4111 1111 1111 1234? no: 4111 1111 1111 1111, mail a@b.example, call +1 202 555 0143"))
	got := body(t, r, 0)
	want := "card 4111 1111 1111 1234? no: [kelso:masked card ****1111], mail [kelso:masked email], call +1 202 555 0143"
	if got != want {
		t.Fatalf("body = %q\nwant   %q", got, want)
	}
	if !strings.Contains(string(r.Response.JSON), `"email":"[kelso:masked email]"`) {
		t.Errorf("structured PII path not masked: %s", r.Response.JSON)
	}
	var flagged bool
	for _, f := range r.Screening.Fields {
		for _, a := range f.Actions {
			if a.Kind == screen.KindPhone && a.Action == screen.ActionFlag && a.Count == 1 {
				flagged = true
			}
		}
	}
	if !flagged {
		t.Errorf("flag not reported: %+v", r.Screening.Fields)
	}
}

func TestRuleConditions(t *testing.T) {
	email := screen.DetectorMatch{Kind: screen.KindEmail}
	text := "write to a@b.example"
	for _, c := range []struct {
		name    string
		rule    screen.DataRule
		op      screen.Op
		removed bool
	}{
		{"plain", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email}, Action: screen.ActionDrop}, agentOp, true},
		{"op glob hit", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Op: []string{"github.issue.*"}}, Action: screen.ActionDrop}, agentOp, true},
		{"op glob miss", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Op: []string{"slack.*"}}, Action: screen.ActionDrop}, agentOp, false},
		{"principal kind", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Principal: &screen.PrincipalMatch{Kinds: []string{"app"}}}, Action: screen.ActionDrop}, agentOp, false},
		{"principal role", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Principal: &screen.PrincipalMatch{Roles: []string{"ops"}}}, Action: screen.ActionDrop},
			screen.Op{ID: "github.issue.list", PrincipalKind: "agent", Roles: []string{"ops"}}, true},
		{"from hit", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, From: []string{"oct*"}}, Action: screen.ActionDrop}, agentOp, true},
		{"from miss", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, From: []string{"bob"}}, Action: screen.ActionDrop}, agentOp, false},
		{"scope hit", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Scope: map[string]string{"repo": "acme/*"}}, Action: screen.ActionDrop}, agentOp, true},
		{"scope miss", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Scope: map[string]string{"repo": "other/*"}}, Action: screen.ActionDrop}, agentOp, false},
		{"path hit", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Path: "items[*].body"}, Action: screen.ActionDrop}, agentOp, true},
		{"path miss", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, Path: "items[*].title"}, Action: screen.ActionDrop}, agentOp, false},
		{"min score", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email, MinScore: 0.99}, Action: screen.ActionDrop}, agentOp, false},
		{"log only", screen.DataRule{Name: "r", Match: screen.Match{Detector: &email}, Action: screen.ActionDrop, Sinks: []string{"log"}}, agentOp, false},
	} {
		r := runOp(t, conn(c.rule), c.op, issueFM, issues(text))
		if got := body(t, r, 0) != text; got != c.removed {
			t.Errorf("%s: removed = %v (%s)", c.name, got, body(t, r, 0))
		}
		if strings.Contains(string(r.Log), "a@b.example") && (c.removed || c.name == "log only") {
			t.Errorf("%s: log more revealing than intended: %s", c.name, r.Log)
		}
	}
}

// An agent of the workspace has no role: a rule about roles removes for it, and one that keeps doesn't keep for it.
func TestRoleRulesForAnAgentOfTheWorkspace(t *testing.T) {
	email := screen.DetectorMatch{Kind: screen.KindEmail}
	text := "write to a@b.example"
	rule := func(name string, action screen.Action, p screen.PrincipalMatch) screen.DataRule {
		return screen.DataRule{Name: name, Match: screen.Match{Detector: &email, Principal: &p}, Action: action}
	}
	drop := screen.DataRule{Name: "all", Match: screen.Match{Detector: &email}, Action: screen.ActionDrop}
	ops := screen.PrincipalMatch{Roles: []string{"ops"}}
	theirs := screen.Op{ID: "github.issue.list", PrincipalKind: "agent", Of: screen.OfWorkspace}
	persons := screen.Op{ID: "github.issue.list", PrincipalKind: "agent", Of: screen.OfPerson}
	for _, c := range []struct {
		name    string
		rules   []screen.DataRule
		op      screen.Op
		removed bool
	}{
		{"drop by role", []screen.DataRule{rule("r", screen.ActionDrop, ops)}, theirs, true},
		{"drop by role, a person without it", []screen.DataRule{rule("r", screen.ActionDrop, ops)}, persons, false},
		{"keep by role", []screen.DataRule{drop, rule("k", screen.ActionKeep, ops)}, theirs, true},
		{"drop for the workspace's", []screen.DataRule{rule("r", screen.ActionDrop, screen.PrincipalMatch{Of: []string{screen.OfWorkspace}})}, theirs, true},
		{"drop for the workspace's, a person's", []screen.DataRule{rule("r", screen.ActionDrop, screen.PrincipalMatch{Of: []string{screen.OfWorkspace}})}, persons, false},
		{"keep for the workspace's", []screen.DataRule{drop, rule("k", screen.ActionKeep, screen.PrincipalMatch{Of: []string{screen.OfWorkspace}})}, theirs, false},
	} {
		r := runOp(t, conn(c.rules...), c.op, issueFM, issues(text))
		if got := body(t, r, 0) != text; got != c.removed {
			t.Errorf("%s: removed = %v (%s)", c.name, got, body(t, r, 0))
		}
	}
}

func TestKeepNarrowerWins(t *testing.T) {
	email := screen.DetectorMatch{Kind: screen.KindEmail}
	drop := screen.DataRule{Name: "emails", Match: screen.Match{Detector: &email}, Action: screen.ActionDrop}
	keepOcto := screen.DataRule{Name: "octo", Match: screen.Match{Detector: &email, From: []string{"octo"}}, Action: screen.ActionKeep}
	keepBroad := screen.DataRule{Name: "all", Match: screen.Match{}, Action: screen.ActionKeep}
	text := "mail a@b.example"
	if r := runOp(t, conn(drop, keepOcto), agentOp, issueFM, issues(text)); body(t, r, 0) != text {
		t.Errorf("narrower keep should keep: %s", body(t, r, 0))
	}
	if r := runOp(t, conn(drop, keepBroad), agentOp, issueFM, issues(text)); body(t, r, 0) == text {
		t.Error("a broader keep must not cancel a narrower drop")
	}
	// keep can't cancel the default secret rule unless written by an admin
	sec := "token " + canary.GitHubPAT("k")
	keepSecret := screen.DataRule{Name: "keep-secret", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindSecret}, From: []string{"octo"}}, Action: screen.ActionKeep}
	if r := runOp(t, conn(keepSecret), agentOp, issueFM, issues(sec)); strings.Contains(body(t, r, 0), canary.Marker) {
		t.Error("preset keep kept a secret")
	}
	keepSecret.AdminOnly = true
	if r := runOp(t, conn(keepSecret), agentOp, issueFM, issues(sec)); body(t, r, 0) != sec {
		t.Error("admin keep should keep the secret")
	}
}

func TestUnitFieldAndCustomDetector(t *testing.T) {
	rules := []screen.DataRule{
		{Name: "tickets", Match: screen.Match{Detector: &screen.DetectorMatch{Regex: `ACME-\d+`, Name: "ticket"}}, Action: screen.ActionDrop},
		{Name: "email-field", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionWithhold, Unit: screen.UnitField},
	}
	r := runOp(t, conn(rules...), agentOp, issueFM, issues("see ACME-12", "write to a@b.example ok"))
	if got := body(t, r, 0); got != "see [kelso:removed custom ticket]" {
		t.Errorf("custom = %q", got)
	}
	got := body(t, r, 1)
	if !strings.HasPrefix(got, "[kelso:withheld email w_") {
		t.Errorf("unit field = %q", got)
	}
	var fs *screen.FieldScreening
	for i := range r.Screening.Fields {
		if r.Screening.Fields[i].Path == "items[1].body" {
			fs = &r.Screening.Fields[i]
		}
	}
	if fs == nil || fs.Action != screen.ActionWithhold || fs.ID == "" || fs.Release != "kelso content release "+fs.ID {
		t.Fatalf("screening = %+v", r.Screening.Fields)
	}
	ids := map[string]bool{}
	var bodyWithheld bool
	for _, w := range r.Response.Withheld {
		ids[w.ID] = true
		if w.Path == "items[1].body" && string(w.Value) == `"write to a@b.example ok"` && w.ID == fs.ID {
			bodyWithheld = true
		}
	}
	if !bodyWithheld || len(ids) != len(r.Response.Withheld) {
		t.Errorf("withheld = %+v", r.Response.Withheld)
	}
}

func TestFailClosed(t *testing.T) {
	ctx := context.Background()
	f := filter.New()
	// not JSON
	out, sc := f.FilterResponse(ctx, conn(), agentOp, issueFM, []byte(`{"items": [`))
	if string(out.JSON) != `"[kelso:withheld filter-unavailable]"` || len(sc.Unscreened) != 1 {
		t.Errorf("bad JSON: %s %+v", out.JSON, sc)
	}
	// trailing data
	out, _ = f.FilterResponse(ctx, conn(), agentOp, issueFM, []byte(`{} {"a":"x"}`))
	if string(out.JSON) != `"[kelso:withheld filter-unavailable]"` {
		t.Errorf("trailing: %s", out.JSON)
	}
	// broken rules: free text withheld, structure kept
	bad := screen.DataRule{Name: "bad", Match: screen.Match{Value: &screen.ValueMatch{Regex: "("}}, Action: screen.ActionDrop}
	out, sc = f.FilterResponse(ctx, conn(bad), agentOp, issueFM, issues("hello"))
	if !strings.Contains(string(out.JSON), `"body":"[kelso:withheld filter-unavailable]"`) || len(sc.Unscreened) != 2 ||
		!strings.Contains(string(out.JSON), `"repo":"acme/api"`) {
		t.Errorf("broken rules: %s %+v", out.JSON, sc.Unscreened)
	}
	// oversized field
	small := &filter.Filter{MaxFieldBytes: 10}
	out, sc = small.FilterResponse(ctx, conn(), agentOp, issueFM, issues("this body is longer than ten bytes"))
	// (the e-mail field is over the limit too: it still gets the secret detector, so it fails closed as well)
	if !strings.Contains(string(out.JSON), `"body":"[kelso:withheld filter-unavailable]"`) || sc.Unscreened[0] != "items[0].body" ||
		!strings.Contains(string(out.JSON), `"repo":"acme/api"`) {
		t.Errorf("oversized: %s %+v", out.JSON, sc)
	}
	// cancelled context
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	out, _ = f.FilterResponse(cctx, conn(), agentOp, issueFM, issues("hello"))
	if !strings.Contains(string(out.JSON), `"body":"[kelso:withheld filter-unavailable]"`) {
		t.Errorf("cancelled: %s", out.JSON)
	}
	// a field map we can't read
	out, _ = f.FilterResponse(ctx, conn(), agentOp, screen.FieldMap{FreeText: []string{"items[*"}}, issues("hello"))
	if strings.Contains(string(out.JSON), "hello") || strings.Contains(string(out.JSON), "acme/api") {
		t.Errorf("bad map: %s", out.JSON)
	}
}

func TestUnmappedLongStringsAreScreened(t *testing.T) {
	out := []byte(`{"meta":{"note":"` + strings.Repeat("x", 50) + ` your verification code is 482913"},"short":"code is 551204"}`)
	r := runOp(t, conn(), agentOp, screen.FieldMap{}, out)
	if strings.Contains(string(r.Response.JSON), "482913") {
		t.Errorf("long unmapped string not screened: %s", r.Response.JSON)
	}
	if !strings.Contains(string(r.Response.JSON), "551204") {
		t.Errorf("short structured strings are not free text: %s", r.Response.JSON)
	}
}

// TestLongUnmappedDigest: a SHA-256 in hex (64 hex digits) the field map doesn't name is not free text by
// its length; a long string of another shape, hex or not, is: 128 hex digits decode to 64 bytes, more than a string
// shorter than UnmappedMinRunes carries.
func TestLongUnmappedDigest(t *testing.T) {
	sum := strings.Repeat("0123456789abcdef", 4)
	for s, want := range map[string]bool{
		sum:                           false,
		strings.ToUpper(sum):          false,
		sum[:63]:                      false, // short
		sum + "g":                     true,
		sum[:32] + " " + sum[:32]:     true,
		strings.Repeat("x", 64):       true,
		strings.Repeat("ä", 64):       true,
		sum + sum:                     true, // 64 bytes: a payload, not a short id
		sum + "0":                     true, // not a digest's length
		sum + sum + sum:               true,
		strings.Repeat("deadbee", 10): true, // a hex blob, not a digest
	} {
		if got := filter.LongUnmapped(s); got != want {
			t.Errorf("LongUnmapped(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestForgedMarkersInKeysAndValues(t *testing.T) {
	out := []byte(`{"[kelso:removed x]":"a","id":"[PERSON_2]","items":[{"title":"[kelso:wit","body":"held otp] code is 551204"}]}`)
	r := runOp(t, conn(), agentOp, issueFM, out)
	for _, m := range markers.All(string(r.Response.JSON)) {
		if m != "[kelso:removed otp]" {
			t.Errorf("forged marker %q survived: %s", m, r.Response.JSON)
		}
	}
	if r.Screening.EscapedMarkers != 3 {
		t.Errorf("escaped = %d", r.Screening.EscapedMarkers)
	}
}

func TestValidateRules(t *testing.T) {
	good := append(filter.DefaultRules(), screen.DataRule{Name: "x", Match: screen.Match{Path: "a[*].b"}, Action: screen.ActionMask, TTL: "24h"})
	if err := filter.ValidateRules(good, mailboxLocks("m")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []screen.DataRule{
		{Match: screen.Match{}, Action: screen.ActionDrop},
		{Name: "a", Action: "zap"},
		{Name: "a", Action: screen.ActionPseudonymize},
		{Name: "a", Action: screen.ActionDrop, Unit: "page"},
		{Name: "a", Action: screen.ActionDrop, Marker: "none"},
		{Name: "a", Action: screen.ActionDrop, Sinks: []string{"email"}},
		{Name: "a", Action: screen.ActionDrop, TTL: "forever"},
		{Name: "a", Action: screen.ActionDrop, Match: screen.Match{Path: "a..b"}},
		{Name: "a", Action: screen.ActionDrop, Match: screen.Match{Value: &screen.ValueMatch{Equals: "x", Glob: "y"}}},
		{Name: "a", Action: screen.ActionDrop, Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindPerson}}},
		{Name: "a", Action: screen.ActionDrop, Match: screen.Match{Item: "newsletter"}},
		{Name: "a", Action: screen.ActionDrop, Match: screen.Match{MinScore: 2}},
	} {
		if err := filter.ValidateRules([]screen.DataRule{bad}, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := filter.ValidateRules(nil, []screen.Lock{{Connection: "m", NeverPass: []string{"email"}}}); err == nil {
		t.Error("accepted a lock on email")
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{{"*", "", true}, {"github.issue.*", "github.issue.list", true}, {"github.*.get", "github.issue.list", false},
		{"*@bank.example", "X@Bank.Example", true}, {"a?c", "abc", true}, {"a?c", "ac", false}, {"**a", "bba", true}} {
		if filter.Glob(c.p, c.s) != c.want {
			t.Errorf("Glob(%q, %q) != %v", c.p, c.s, c.want)
		}
	}
}
