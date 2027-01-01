package policy

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/manifest"
)

// TestRawRequestOnALongReadsRoute: a raw request counts as the reads its own path returns (manifest.Route.RawReads). A deny
// of one of those refuses it. One of another read, or of the long read, doesn't: the path returns less than the long read.
func TestRawRequestOnALongReadsRoute(t *testing.T) {
	const long = "github.repo.activity.list"
	issues, pulls, comments, reviews := "github.issue.list", "github.pull.list", "github.issue.comment.list", "github.pull.review.list"
	all := []string{issues, pulls, comments, reviews, long}
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "github" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string][]string{
		"/repos/acme/api/issues":          {issues, pulls},   // github.issue.list covers the pull requests in it
		"/repos/acme/api/issues/comments": {comments, pulls}, // and the comments on them beside those on issues
		"/repos/acme/api/pulls/comments":  {reviews},
		"/repos/acme/api/pulls/7/reviews": {reviews},
	}
	for path, returns := range paths {
		call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: path})
		if err != nil {
			t.Fatal(err)
		}
		d := desc(op("", "read", 1))
		d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
		for _, denied := range all {
			p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: ["+denied+"] } }, outcome: deny } ]\n")
			want := core.OutcomeAllow
			if slices.Contains(returns, denied) {
				want = core.OutcomeDeny
			}
			if got := decide(p, d); got.Outcome != want {
				t.Errorf("GET %s with a deny of %s: %+v, want %s", path, denied, got, want)
			}
		}
	}
	var routes int
	for _, op := range m.Ops {
		if op.ID == long {
			routes = len(op.Routes)
		}
	}
	if routes != len(paths) {
		t.Errorf("the long read has %d routes, tested are %d", routes, len(paths))
	}
}

// Who allowed one of the lists by name, or gave a token only that one, keeps its raw form. A repository's comments are also
// those on pull requests, so they need both. The paths of the two comment lists also fit the route of a single issue or pull
// request ("comments" in the place of the number), and a request counts for every route it fits.
func TestRawRequestOnALongReadsRouteByName(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "github" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	const head = "version: 1\nconnections: { github-org: {} }\n"
	named := func(op string) string {
		return head + "permissions: { shortcut: full-access }\nrules: [ { id: n, match: { op: { id: [" + op + "] } }, outcome: allow }, " +
			"{ id: rest, match: { op: { kind: read } }, outcome: allow } ]\n"
	}
	for _, c := range []struct {
		path, src string
		ops       []string // the token's
		want      core.Outcome
	}{
		{"/repos/acme/api/issues", named("github.issue.list"), []string{"github.issue.list"}, core.OutcomeAllow},
		{"/repos/acme/api/issues", named("github.issue.list"), []string{"github.repo.activity.list"}, core.OutcomeDeny},
		{"/repos/acme/api/pulls/7/reviews", named("github.pull.review.list"), []string{"github.pull.review.list"}, core.OutcomeAllow},
		{"/repos/acme/api/pulls/comments", named("github.pull.review.list"), []string{"github.pull.review.list", "github.pull.get", "github.pull.checks.get"}, core.OutcomeAllow},
		{"/repos/acme/api/issues/comments", named("github.issue.comment.list"), []string{"github.issue.comment.list", "github.pull.list", "github.issue.get"}, core.OutcomeAllow},
		{"/repos/acme/api/issues/comments", named("github.issue.comment.list"), []string{"github.pull.list"}, core.OutcomeDeny},
		{"/repos/acme/api/issues/comments", named("github.issue.comment.list"), []string{"github.issue.comment.list", "github.issue.get"}, core.OutcomeDeny},
	} {
		call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: c.path})
		if err != nil {
			t.Fatal(err)
		}
		d := desc(op("", "read", 1))
		d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
		d.Principal.Constraints.Ops = c.ops
		if got := decide(coversPolicy(t, ix, c.src), d); got.Outcome != c.want {
			t.Errorf("GET %s with a token for %v: %+v, want %s", c.path, c.ops, got, c.want)
		}
	}
}

// Who may see a file's details in Drive and make unknown reads, but not read a file's text, gets its content by no raw request:
// not of a revision, not as a comment's quote, and not with another spelling of the path, a "/" at its end included, or of the parameters.
func TestRawRequestsForAFilesContent(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "google" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	details := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\n"+
		"rules: [ { id: r, match: { op: { id: [google.drive.file.text.get] } }, outcome: deny } ]\n")
	const file = "/drive/v3/files/f1"
	for path, want := range map[string]core.Outcome{
		file: core.OutcomeDeny, "/drive/v3/Files/f1": core.OutcomeDeny,
		file + "/export":       core.OutcomeDeny,
		file + "/revisions/r1": core.OutcomeDeny, file + "/REVISIONS/r1": core.OutcomeDeny,
		file + "/comments": core.OutcomeDeny, file + "/comments/c1": core.OutcomeDeny,
		file + "/": core.OutcomeDeny, file + "/export/": core.OutcomeDeny, file + "/revisions/r1/": core.OutcomeDeny,
		"/drive/v3/files": core.OutcomeAllow, file + "/revisions": core.OutcomeAllow, "/drive/v3/about": core.OutcomeAllow,
	} {
		for _, query := range []url.Values{nil, {"alt": {"media"}}, {"ALT": {"MEDIA"}}, {"$alt": {"media"}, "acknowledgeAbuse": {"true"}}} {
			call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: path, Query: query})
			if err != nil {
				t.Errorf("GET %s %v: %v", path, query, err)
				continue
			}
			d := desc(op("", "read", 1))
			d.Connection.Connector = "google"
			d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
			if got := decide(details, d); got.Outcome != want {
				t.Errorf("GET %s %v: %+v, want %s", path, query, got, want)
			}
		}
	}
}

// slack.link.resolve asks Slack who the connection is before it reads a conversation. A raw request for that shows neither a
// conversation nor a message, so it stays slack.auth.get alone, for the rules and for a token.
func TestRawRequestForWhoTheConnectionIs(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "slack" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	const head = "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\n"
	rule := func(op, outcome string) string {
		return head + "rules: [ { id: r, match: { op: { id: [" + op + "] } }, outcome: " + outcome + " } ]\n"
	}
	for _, c := range []struct {
		path, src string
		ops       []string // the token's
		want      core.Outcome
	}{
		{"/auth.test", rule("slack.channel.get", "deny"), nil, core.OutcomeAllow},
		{"/auth.test", rule("slack.channel.get", "ask"), nil, core.OutcomeAllow},
		{"/auth.test", rule("slack.link.resolve", "deny"), nil, core.OutcomeAllow},
		{"/auth.test", rule("slack.auth.get", "deny"), nil, core.OutcomeDeny},
		{"/auth.test", head, []string{"slack.auth.get"}, core.OutcomeAllow},
		{"/auth.test", head, []string{"slack.link.resolve"}, core.OutcomeDeny},
		{"/conversations.info", rule("slack.channel.get", "deny"), nil, core.OutcomeDeny},
	} {
		call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: c.path})
		if err != nil {
			t.Fatal(err)
		}
		d := desc(op("", "read", 1))
		d.Connection.Connector = "slack"
		d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
		d.Principal.Constraints.Ops = c.ops
		if got := decide(coversPolicy(t, ix, c.src), d); got.Outcome != c.want {
			t.Errorf("GET %s with a token for %v under %s: %+v, want %s", c.path, c.ops, c.src, got, c.want)
		}
	}
}

// A service may answer a path with a "/" at its end as the one without, or have another resource there. So a raw read with one
// needs both: that its operation may run, and that requests kelso doesn't recognise may. A pattern of the owner's that takes the
// path doesn't get it past a rule on the operation.
func TestRawReadWithASlashAtTheEndNeedsBoth(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "github" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	everything := []manifest.Pattern{{ID: "own.reads", Match: manifest.PatternMatch{HTTP: &manifest.HTTPMatch{Methods: []string{"GET"},
		Path: "/repos/**"}}, As: manifest.PatternClass{Kind: manifest.KindRead, Risk: 1}}}
	rule := func(id, outcome string) string {
		return "rules: [ { id: r, match: { op: { id: [" + id + "] } }, outcome: " + outcome + " } ]\n"
	}
	const allow, ask, deny = core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny
	for _, c := range []struct {
		name, unknown, rules          string
		owner                         []manifest.Pattern
		records, slash, other, otherS core.Outcome // the operation's path, with a "/", and a path of no operation likewise
	}{
		{name: "both allowed", unknown: "reads", records: allow, slash: allow, other: allow, otherS: allow},
		{name: "unknown denied", unknown: "deny", records: allow, slash: deny, other: deny, otherS: deny},
		{name: "operation denied", unknown: "reads", rules: rule("github.repo.get", "deny"), records: deny, slash: deny, other: allow, otherS: allow},
		{name: "operation asks", unknown: "reads", rules: rule("github.repo.get", "ask"), records: ask, slash: ask, other: allow, otherS: allow},
		{name: "operation denied, a pattern for all", unknown: "deny", rules: rule("github.repo.get", "deny"), owner: everything,
			records: deny, slash: deny, other: allow, otherS: allow},
	} {
		p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, unknown: "+c.unknown+" }\n"+c.rules)
		for path, want := range map[string]core.Outcome{"/repos/acme/api": c.records, "/repos/acme/api/": c.slash,
			"/repos/acme/api/unheard": c.other, "/repos/acme/api/unheard/": c.otherS} {
			call, err := reach.HTTP(m, router, c.owner, reach.HTTPRequest{Method: "GET", Path: path})
			if err != nil {
				t.Fatal(err)
			}
			d := desc(op("", "read", 1))
			d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
			if got := decide(p, d); got.Outcome != want {
				t.Errorf("%s: GET %s: %+v, want %s", c.name, path, got, want)
			}
		}
	}
}

// What an operation covers holds with the "/" too, and so does each operation of a path that stands for several.
func TestRawReadWithASlashAtTheEndAndWhatItCovers(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "github" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/repos/acme/api/issues/", "/repos/acme/api/issues/comments/"} { // github.issue.list; several reads
		call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: path})
		if err != nil {
			t.Fatal(err)
		}
		d := desc(op("", "read", 1))
		d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
		for denied, want := range map[string]core.Outcome{"github.pull.list": core.OutcomeDeny, "github.repo.get": core.OutcomeAllow} {
			p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, unknown: reads }\n"+
				"rules: [ { id: r, match: { op: { id: ["+denied+"] } }, outcome: deny } ]\n")
			if got := decide(p, d); got.Outcome != want {
				t.Errorf("GET %s with a deny of %s: %+v, want %s", path, denied, got, want)
			}
		}
	}
}

// A raw request doesn't show which operations it counts as, so the decision names those whose rules refuse or ask: the person who is
// to approve it sees why they are asked.
func TestRawReadNamesTheOperationWhoseRuleDecides(t *testing.T) {
	ms := catalogManifests(t)
	ix := NewCoverIndex(ms...)
	m := ms[slices.IndexFunc(ms, func(m *manifest.Manifest) bool { return m.ID == "github" })]
	router, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, rules string
		want        core.Outcome
		as          []string
	}{
		{"/repos/acme/api/pulls/", "github.pull.list: ask", core.OutcomeAsk, []string{"github.pull.list"}},
		{"/repos/acme/api/pulls/", "github.pull.list: deny", core.OutcomeDeny, []string{"github.pull.list"}},
		{"/repos/acme/api/pulls/", "github.repo.get: deny", core.OutcomeAllow, nil},
		{"/repos/acme/api/pulls", "github.pull.list: ask", core.OutcomeAsk, nil}, // its own operation
		{"/repos/acme/api", "github.repo.get: ask", core.OutcomeAsk, []string{"github.repo.get"}},
		{"/repos/acme/api", "github.pull.list: ask", core.OutcomeAllow, nil},
		{"/repos/acme/api/", "github.repo.get: ask", core.OutcomeAsk, []string{"github.repo.get"}},
	} {
		id, outcome, _ := strings.Cut(c.rules, ": ")
		p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, unknown: reads }\n"+
			"rules: [ { id: r, match: { op: { id: ["+id+"] } }, outcome: "+outcome+" } ]\n")
		call, err := reach.HTTP(m, router, nil, reach.HTTPRequest{Method: "GET", Path: c.path})
		if err != nil {
			t.Fatal(err)
		}
		d := desc(op("", "read", 1))
		d.Tier, d.Op, d.HTTP = core.TierHTTP, &call.Op, call.HTTP
		if got := decide(p, d); got.Outcome != c.want || !slices.Equal(got.DecidedAs, c.as) {
			t.Errorf("GET %s with %s: %s as %v, want %s as %v", c.path, c.rules, got.Outcome, got.DecidedAs, c.want, c.as)
		}
	}
}
