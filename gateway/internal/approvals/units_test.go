package approvals_test

import (
	"crypto/sha256"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant/jcs"
)

const wsp = core.WorkspaceID("wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa")

func principal(id core.PrincipalID, chain []core.PrincipalID, roles []string, scopes ...string) core.Principal {
	p := core.Principal{Workspace: wsp, ID: id, Kind: id.Kind(), Roles: roles, Scopes: scopes,
		Chain: core.Chain{IDs: chain}}
	return p
}

// Who may decide, as a table (08 Who may decide).
func TestCanDecideTable(t *testing.T) {
	t.Parallel()
	const (
		owner = core.PrincipalID("usr_owner000000000000000000000")
		other = core.PrincipalID("usr_other000000000000000000000")
		mac   = core.PrincipalID("dev_mac0000000000000000000000")
		phone = core.PrincipalID("dev_phone00000000000000000000")
		agent = core.PrincipalID("agt_agent00000000000000000000")
		svc   = core.PrincipalID("svc_board00000000000000000000")
	)
	ownerWeb := principal(owner, []core.PrincipalID{owner}, []string{"owner"})
	ownerWeb.WebSession = "wss_x"
	ownerToken := principal(owner, []core.PrincipalID{owner}, []string{"owner"}, core.ScopeApprovalsDecide)
	ownerNoScope := principal(owner, []core.PrincipalID{owner}, []string{"owner"})
	macP := principal(mac, []core.PrincipalID{owner, mac}, []string{"owner"}, core.ScopeApprovalsDecide)
	phoneP := principal(phone, []core.PrincipalID{owner, phone}, []string{"owner"}, core.ScopeApprovalsDecide)
	phoneNoScope := principal(phone, []core.PrincipalID{owner, phone}, []string{"owner"})
	agentP := principal(agent, []core.PrincipalID{owner, mac, agent}, []string{"owner"}, core.ScopeApprovalsDecide)
	svcP := principal(svc, []core.PrincipalID{owner, svc}, []string{"owner"}, core.ScopeApprovalsDecide)
	otherWeb := principal(other, []core.PrincipalID{other}, []string{"approver"})
	otherWeb.WebSession = "wss_y"
	limited := phoneP
	limited.Constraints.Connections = []string{"con_otherconnection0000000000"}
	limitedOps := phoneP
	limitedOps.Constraints.Ops = []string{"github.pull.*"}
	readsOnly := phoneP
	readsOnly.Constraints = core.Constraints{Connections: []string{"con_github000000000000000000"}, May: map[string][]string{"con_github000000000000000000": {"read"}}}
	writesOnly := readsOnly
	writesOnly.Constraints.May = map[string][]string{"con_github000000000000000000": {"write"}}
	labelled := phoneP
	labelled.Constraints = core.Constraints{Connections: []string{"con_github000000000000000000"}, Ops: []string{"github.issue.*"}}

	byAgent := approvals.Subject{Workspace: wsp, Requester: core.Chain{IDs: []core.PrincipalID{owner, mac, agent}},
		Connection: "con_github000000000000000000", Op: "github.issue.comment.create@1"}
	changes, reads := byAgent, byAgent
	changes.Needs, reads.Needs = []string{"write"}, []string{"read"}
	byOwner := byAgent
	byOwner.Requester = core.Chain{IDs: []core.PrincipalID{owner}}
	approverRole := byAgent
	approverRole.Spec = core.ApproverSpec{Roles: []string{"approver"}}
	selfAllowed := byOwner
	selfAllowed.Spec = core.ApproverSpec{AllowSelf: true}
	selfFloor := selfAllowed
	selfFloor.Floor = true
	connOwner := byAgent
	connOwner.Spec, connOwner.Owner = core.ApproverSpec{ConnectionOwner: true}, core.UserID(other)
	otherWorkspace := byAgent
	otherWorkspace.Workspace = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	// A registered app's own token names the user as its subject: chain [owner], the app beside it.
	const app = core.AppID("app_board00000000000000000000")
	byApp := byOwner
	byApp.App = app
	byAppFloor := byApp
	byAppFloor.Floor = true
	byAppAgent := byAgent
	byAppAgent.Requester, byAppAgent.App = core.Chain{IDs: []core.PrincipalID{owner, agent}}, app
	appToken := principal(owner, []core.PrincipalID{owner}, []string{"owner"}, core.ScopeApprovalsDecide)
	appToken.App = string(app)

	tests := []struct {
		name     string
		p        core.Principal
		sub      approvals.Subject
		passkey  bool
		resolves bool         // ResolveDecider accepts p
		want     problem.Code // CanDecide; "" = may decide
	}{
		{"owner decides for its agents", ownerWeb, byAgent, true, true, ""},
		{"owner denies for its agents without a passkey", ownerWeb, byAgent, false, true, ""},
		{"owner with a decide token", ownerToken, byAgent, false, true, ""},
		{"owner token without the scope", ownerNoScope, byAgent, true, false, ""},
		{"another device of the owner", phoneP, byAgent, false, true, ""},
		{"a device without the scope", phoneNoScope, byAgent, true, false, ""},
		{"the device an agent runs under, bare token", macP, byAgent, false, true, problem.InsufficientScope},
		{"the device an agent runs under, owner's passkey", macP, byAgent, true, true, ""},
		{"an agent never decides", agentP, byAgent, true, false, ""},
		{"a service never decides (reviewers come later)", svcP, byAgent, true, false, ""},
		{"own request", ownerWeb, byOwner, true, true, problem.InsufficientScope},
		{"own request from another device", phoneP, byOwner, true, true, problem.InsufficientScope},
		{"own request, allow_self", ownerWeb, selfAllowed, true, true, ""},
		{"own request, allow_self, floor", ownerWeb, selfFloor, true, true, problem.InsufficientScope},
		{"an app's request, its user decides", ownerWeb, byApp, true, true, ""},
		{"an app's request, its user denies without a passkey", ownerWeb, byApp, false, true, ""},
		{"an app's request under the floor, its user decides", ownerWeb, byAppFloor, true, true, ""},
		{"an app's request, the user's decide token", ownerToken, byApp, false, true, ""},
		{"an agent the app minted, its user decides", ownerWeb, byAppAgent, true, true, ""},
		{"an app's token never decides", appToken, byApp, true, false, ""},
		{"another user outside the spec of an app's request", otherWeb, byApp, true, true, problem.NotFound},
		{"a user outside the default spec", otherWeb, byAgent, true, true, problem.NotFound},
		{"a user in the spec's role", otherWeb, approverRole, true, true, ""},
		{"the owner outside an explicit spec", ownerWeb, approverRole, true, true, problem.NotFound},
		{"connection owner", otherWeb, connOwner, true, true, ""},
		{"token limited to another connection", limited, byAgent, true, true, problem.NotFound},
		{"token limited to other ops", limitedOps, byAgent, true, true, problem.NotFound},
		{"token limited by label and op glob", labelled, byAgent, true, true, ""},
		{"token that only reads there, a change", readsOnly, changes, true, true, problem.NotFound},
		{"token that only reads there, a read", readsOnly, reads, true, true, ""},
		{"token that may not read there, a change", writesOnly, changes, true, true, problem.NotFound},
		{"another workspace", ownerWeb, otherWorkspace, true, true, problem.NotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, err := approvals.ResolveDecider(tc.p)
			if (err == nil) != tc.resolves {
				t.Fatalf("ResolveDecider: %v", err)
			}
			if err != nil {
				if kelso.CodeOf(err) != problem.InsufficientScope {
					t.Fatalf("ResolveDecider code %v", err)
				}
				return
			}
			if got := code(approvals.CanDecide(d, tc.sub, tc.passkey)); got != tc.want {
				t.Fatalf("CanDecide = %v, want %q", got, tc.want)
			}
		})
	}
}

// Property: CanDecide never lets a principal in the requester's chain other than the root user decide without a
// passkey, and never lets the requester's own user approve their own request (no app asked for them) unless
// allow_self is set and the floor didn't ask.
func TestCanDecideProperty(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		owner := core.PrincipalID("usr_owner000000000000000000000")
		devs := []core.PrincipalID{"dev_a00000000000000000000000", "dev_b00000000000000000000000"}
		dev := rapid.SampledFrom(devs).Draw(t, "dev")
		reqChain := []core.PrincipalID{owner}
		if rapid.Bool().Draw(t, "via device") {
			reqChain = append(reqChain, rapid.SampledFrom(devs).Draw(t, "req dev"))
			if rapid.Bool().Draw(t, "agent") {
				reqChain = append(reqChain, "agt_x0000000000000000000000000")
			}
		}
		sub := approvals.Subject{Workspace: wsp, Requester: core.Chain{IDs: reqChain}, Connection: "con_x000000000000000000000000",
			Op: "a.b@1", Spec: core.ApproverSpec{AllowSelf: rapid.Bool().Draw(t, "self")}, Floor: rapid.Bool().Draw(t, "floor"),
			App: rapid.SampledFrom([]core.AppID{"", "app_x0000000000000000000000000"}).Draw(t, "app")}
		var p core.Principal
		if rapid.Bool().Draw(t, "web") {
			p = principal(owner, []core.PrincipalID{owner}, []string{"owner"})
			p.WebSession = "wss_x"
		} else {
			p = principal(dev, []core.PrincipalID{owner, dev}, []string{"owner"}, core.ScopeApprovalsDecide)
		}
		passkey := rapid.Bool().Draw(t, "passkey")
		d, err := approvals.ResolveDecider(p)
		if err != nil {
			t.Fatal(err)
		}
		err = approvals.CanDecide(d, sub, passkey)
		if err == nil {
			if sub.Requester.Leaf() == owner && sub.App == "" && (!sub.Spec.AllowSelf || sub.Floor) {
				t.Fatal("self-approval allowed")
			}
			if !passkey {
				for _, x := range p.Chain.IDs {
					if x != owner && sub.Requester.Contains(x) {
						t.Fatal("own chain decided without a passkey")
					}
				}
			}
		}
	})
}

// BuildBinding: route parameters bind by value, JSON body members by hash; a field every request carries binds,
// one no request carries is listed as absent, one only some requests carry is refused; multi-valued query
// parameters bind as a list; requests that disagree are refused.
func TestBuildBinding(t *testing.T) {
	t.Parallel()
	path := kit.Request{PathParams: map[string]string{"owner": "acme", "repo": "api", "number": "412"}}
	merge := path
	merge.Body = []byte(`{"merge_method":"squash","sha":"abc"}`)
	merge.ContentType = "application/json"
	q := kit.Request{Query: url.Values{"channel": {"C1"}}}
	tests := []struct {
		name   string
		fields []string
		reqs   []kit.Request
		bind   map[string]string
		bh     []string
		absent []string
		err    bool
	}{
		{name: "path params", fields: []string{"owner", "repo", "number"}, reqs: []kit.Request{path},
			bind: map[string]string{"owner": "acme", "repo": "api", "number": "412"}},
		{name: "absent field (merge base) is listed", fields: []string{"owner", "repo", "number", "base"}, reqs: []kit.Request{merge},
			bind: map[string]string{"owner": "acme", "repo": "api", "number": "412"}, absent: []string{"base"}},
		{name: "body member by hash", fields: []string{"owner", "sha"}, reqs: []kit.Request{merge},
			bind: map[string]string{"owner": "acme"}, bh: []string{"/sha"}},
		{name: "query param", fields: []string{"channel"}, reqs: []kit.Request{q}, bind: map[string]string{"channel": "C1"}},
		{name: "multi-valued query param is a list", fields: []string{"label"},
			reqs: []kit.Request{{Query: url.Values{"label": {"a", "b"}}}}, bind: map[string]string{"label[]": `["a","b"]`}},
		{name: "a comma inside one value is not a list", fields: []string{"label"},
			reqs: []kit.Request{{Query: url.Values{"label": {"a,b"}}}}, bind: map[string]string{"label": "a,b"}},
		{name: "a list differs from a single value", fields: []string{"label"},
			reqs: []kit.Request{{Query: url.Values{"label": {"a", "b"}}}, {Query: url.Values{"label": {`["a","b"]`}}}}, err: true},
		{name: "query value not UTF-8", fields: []string{"label"},
			reqs: []kit.Request{{Query: url.Values{"label": {"a", "\xff"}}}}, err: true},
		{name: "no requests", fields: []string{"owner"}, bind: map[string]string{}, absent: []string{"owner"}},
		{name: "same value in every request", fields: []string{"owner"}, reqs: []kit.Request{path, merge},
			bind: map[string]string{"owner": "acme"}},
		{name: "route param of only some requests", fields: []string{"number"},
			reqs: []kit.Request{path, {PathParams: map[string]string{"owner": "acme"}}}, err: true},
		{name: "member of only some bodies", fields: []string{"sha"},
			reqs: []kit.Request{merge, {Body: []byte(`{"title":"x"}`)}}, err: true},
		{name: "bodyless requests don't count for body members", fields: []string{"sha"}, reqs: []kit.Request{merge, path},
			bind: map[string]string{}, bh: []string{"/sha"}},
		{name: "differing values", fields: []string{"repo"}, reqs: []kit.Request{path, {PathParams: map[string]string{"repo": "other"}}}, err: true},
		{name: "differing body values", fields: []string{"sha"}, reqs: []kit.Request{merge, {Body: []byte(`{"sha":"def"}`)}}, err: true},
		{name: "duplicate members", fields: []string{"sha"}, reqs: []kit.Request{{Body: []byte(`{"sha":"a","sha":"b"}`)}}, err: true},
		{name: "not JSON", fields: []string{"sha"}, reqs: []kit.Request{{Body: []byte(`sha=abc`)}}, err: true},
		{name: "form body is not searched", fields: []string{"sha"},
			reqs: []kit.Request{{Body: []byte(`sha=abc`), ContentType: "application/x-www-form-urlencoded"}},
			bind: map[string]string{}, absent: []string{"sha"}},
		{name: "array body has no members", fields: []string{"sha"}, reqs: []kit.Request{{Body: []byte(`[1]`)}},
			bind: map[string]string{}, absent: []string{"sha"}},
		{name: "empty field", fields: []string{""}, reqs: []kit.Request{path}, err: true},
		{name: "pointer escaping", fields: []string{"a/b~c"}, reqs: []kit.Request{{Body: []byte(`{"a/b~c":1}`)}},
			bind: map[string]string{}, bh: []string{"/a~1b~0c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := approvals.BuildBinding(tc.fields, tc.reqs)
			if tc.err {
				if !errors.Is(err, approvals.ErrBinding) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !mapsEqual(b.Bind, tc.bind) {
				t.Fatalf("bind %v, want %v", b.Bind, tc.bind)
			}
			if !slices.Equal(b.Absent, tc.absent) {
				t.Fatalf("absent %v, want %v", b.Absent, tc.absent)
			}
			if len(b.BH) != len(tc.bh) {
				t.Fatalf("bh %v, want keys %v", b.BH, tc.bh)
			}
			for _, k := range tc.bh {
				if _, ok := b.BH[k]; !ok {
					t.Fatalf("bh %v lacks %s", b.BH, k)
				}
			}
		})
	}
	// The hash is SHA-256(JCS(value)): key order and spacing don't matter.
	b1, _ := approvals.BuildBinding([]string{"x"}, []kit.Request{{Body: []byte(`{"x":{"b":1,"a":2}}`)}})
	b2, _ := approvals.BuildBinding([]string{"x"}, []kit.Request{{Body: []byte(`{ "x" : {"a":2, "b":1} }`)}})
	canon, _ := jcs.Canonicalize([]byte(`{"a":2,"b":1}`))
	if b1.BH["/x"] != b2.BH["/x"] || b1.BH["/x"] != sha256.Sum256(canon) {
		t.Fatal("bh is not SHA-256(JCS(value))")
	}
}

func FuzzBuildBinding(f *testing.F) {
	f.Add("sha", []byte(`{"sha":"abc"}`), "application/json", "owner", "acme", "a,b")
	f.Add("x", []byte(`{"x":1,"x":2}`), "", "x", "1", "")
	f.Add("a/b", []byte("\xff"), "text/plain", "", "", "\xff")
	f.Fuzz(func(t *testing.T, field string, body []byte, ct, param, value, q string) {
		r := kit.Request{Body: body, ContentType: ct, PathParams: map[string]string{param: value},
			Query: url.Values{field: {q, value}}}
		b, err := approvals.BuildBinding([]string{field}, []kit.Request{r, r})
		if err != nil {
			if !errors.Is(err, approvals.ErrBinding) {
				t.Fatalf("unwrapped error %v", err)
			}
			for _, v := range []string{string(body), value, q} {
				if len(v) > 8 && !strings.Contains(field, v) && strings.Contains(err.Error(), v) {
					t.Fatal("error quotes a value")
				}
			}
			return
		}
		if len(b.Bind) > 1 || len(b.BH) > 1 || len(b.Bind)+len(b.BH)+len(b.Absent) == 0 {
			t.Fatalf("field bound %v %v absent %v", b.Bind, b.BH, b.Absent)
		}
	})
}

// DisplayLine and DisplayText: the output never carries a character that reorders, hides or breaks text (newline
// and tab only in DisplayText), look-alike letters in mixed-script words are escaped and counted, and text with
// nothing to escape passes unchanged.
func TestDisplayEscapeProperty(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		s := rapid.String().Draw(t, "s")
		line, lr := approvals.DisplayLine(s)
		checkEscaped(t, line, false)
		text, tr := approvals.DisplayText(s)
		checkEscaped(t, text, true)
		if lr.Confusables != tr.Confusables || lr.Hidden < tr.Hidden {
			t.Fatalf("line report %+v, text report %+v", lr, tr)
		}
		if !strings.ContainsAny(s, "\\\n\t") && !lr.Flagged() && line != s {
			t.Fatalf("DisplayLine(%q) = %q with nothing flagged", s, line)
		}
	})
	for _, tc := range []struct{ in, line, text string }{
		{"plain text, ünïcode ✓", "plain text, ünïcode ✓", "plain text, ünïcode ✓"},
		{"acme/ap\u0456", `acme/ap\u{0456}`, `acme/ap\u{0456}`}, // Cyrillic \u0456 in a Latin word
		{"a\u202eb", `a\u{202E}b`, `a\u{202E}b`},
		{"main\nrepo: acme/api", `main\u{000A}repo: acme/api`, "main\nrepo: acme/api"},
		{"col\tumn", `col\u{0009}umn`, "col\tumn"},
		{"end\\\nnext", `end\\\u{000A}next`, "end\\\\\nnext"},
		{"a\\\u200bb", `a\\\u{200B}b`, `a\\\u{200B}b`},                        // backslash before a hidden character
		{`C:\users`, `C:\users`, `C:\users`},                                  // a backslash that starts no escape
		{`Set: \Flagged \Seen`, `Set: \Flagged \Seen`, `Set: \Flagged \Seen`}, // IMAP flags
		{`literal \u{000A}`, `literal \\u{000A}`, `literal \\u{000A}`},
		{"\x1b[2K", `\u{001B}[2K`, `\u{001B}[2K`},
		{"zero\u200bwidth", `zero\u{200B}width`, `zero\u{200B}width`},
	} {
		if got, _ := approvals.DisplayLine(tc.in); got != tc.line {
			t.Errorf("DisplayLine(%q) = %q, want %q", tc.in, got, tc.line)
		}
		if got, _ := approvals.DisplayText(tc.in); got != tc.text {
			t.Errorf("DisplayText(%q) = %q, want %q", tc.in, got, tc.text)
		}
	}
	if _, r := approvals.DisplayLine("acme/ap\u0456"); r.Confusables != 1 {
		t.Errorf("confusable not counted: %+v", r)
	}
}

type fataler interface{ Fatalf(string, ...any) }

func checkEscaped(t fataler, e string, multiline bool) {
	if !utf8.ValidString(e) {
		t.Fatalf("invalid UTF-8 out: %q", e)
	}
	for _, r := range e {
		if multiline && (r == '\n' || r == '\t') {
			continue
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			t.Fatalf("unescaped %U in %q", r, e)
		}
	}
}

func FuzzDisplayLine(f *testing.F) {
	for _, s := range []string{"", "a\u202eb", "\x00\xff", `\u{202E}`, "\U000E0041", "x\\\n\ty", "ap\u0456"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		line, _ := approvals.DisplayLine(s)
		checkEscaped(t, line, false)
		text, _ := approvals.DisplayText(s)
		checkEscaped(t, text, true)
	})
}

// The state machine: only the edges of 08 exist, terminal statuses have none, and everything reachable from
// pending ends in a terminal status.
func TestStateMachine(t *testing.T) {
	t.Parallel()
	all := []core.ApprovalStatus{core.ApprovalPending, core.ApprovalApproved, core.ApprovalDenied, core.ApprovalExpired,
		core.ApprovalCancelled, core.ApprovalExecuting, core.ApprovalExecuted, core.ApprovalFailed, core.ApprovalUnknown}
	edges := map[[2]core.ApprovalStatus]bool{
		{core.ApprovalPending, core.ApprovalApproved}: true, {core.ApprovalPending, core.ApprovalDenied}: true,
		{core.ApprovalPending, core.ApprovalExpired}: true, {core.ApprovalPending, core.ApprovalCancelled}: true,
		{core.ApprovalApproved, core.ApprovalExecuting}: true, {core.ApprovalApproved, core.ApprovalFailed}: true,
		{core.ApprovalApproved, core.ApprovalCancelled}: true,
		{core.ApprovalApproved, core.ApprovalExpired}:   true, {core.ApprovalExecuting, core.ApprovalExecuted}: true,
		{core.ApprovalExecuting, core.ApprovalFailed}: true, {core.ApprovalExecuting, core.ApprovalUnknown}: true,
	}
	for _, a := range all {
		for _, b := range all {
			if approvals.Allowed(a, b) != edges[[2]core.ApprovalStatus{a, b}] {
				t.Errorf("Allowed(%s, %s) = %v", a, b, !edges[[2]core.ApprovalStatus{a, b}])
			}
			if approvals.Terminal(a) && approvals.Allowed(a, b) {
				t.Errorf("terminal %s has an edge to %s", a, b)
			}
		}
	}
	rapid.Check(t, func(t *rapid.T) {
		s := core.ApprovalPending
		for i := 0; !approvals.Terminal(s); i++ {
			var next []core.ApprovalStatus
			for _, b := range all {
				if approvals.Allowed(s, b) {
					next = append(next, b)
				}
			}
			if len(next) == 0 || i > 10 {
				t.Fatalf("stuck in %s", s)
			}
			s = rapid.SampledFrom(next).Draw(t, "next")
		}
	})
}

// Resolution never panics on odd principals and only resolves users and their devices.
func TestResolveDeciderNoPanic(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		ids := rapid.SliceOfN(rapid.SampledFrom([]core.PrincipalID{"", "usr_a", "dev_b", "agt_c", "svc_d", "app_e", "brk_f", "x"}), 0, 4).Draw(t, "chain")
		id := rapid.SampledFrom(append(ids, "usr_z", "")).Draw(t, "id")
		p := core.Principal{Workspace: wsp, ID: id, Chain: core.Chain{IDs: ids}, Scopes: []string{core.ScopeApprovalsDecide}}
		d, err := approvals.ResolveDecider(p)
		if err == nil {
			if d.User != core.UserID(ids[0]) || ids[0].Kind() != "user" || (id.Kind() != "user" && id.Kind() != "device") {
				t.Fatalf("resolved %v for chain %v id %s", d.User, ids, id)
			}
		} else if kelso.CodeOf(err) != problem.InsufficientScope {
			t.Fatal(err)
		}
	})
}
