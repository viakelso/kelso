package policy

import (
	"net/url"
	"slices"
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
// not of a revision, not as a comment's quote, and not with another spelling of the path or of the parameters.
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
