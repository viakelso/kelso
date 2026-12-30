package jira_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
)

// normalizeCtx is the Ctx Normalize gets: the connection only; it must not send.
func normalizeCtx() kit.Ctx { return failCtx{context.Background()} }

func readPage(t *testing.T, name string) kit.RawPage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return kit.RawPage{Status: 200, Body: b}
}

// TestNormalizeGolden: normaliser golden tests on fixture pages: every event
// type of the kind (created, updated, closed, reopened, commented), an unknown change kept in changes (custom
// fields), a comment edit, a close with a comment, an update the page doesn't explain, and items it can't use
// marked unusable. JQL can't see deletions, so no page produces one.
func TestNormalizeGolden(t *testing.T) {
	for name, want := range map[string]int{"kinds": 0, "skipped": 6} {
		t.Run(name, func(t *testing.T) {
			events, err := jira.IssueChanged{}.Normalize(normalizeCtx(), readPage(t, name))
			if err != nil {
				t.Fatal(err)
			}
			events, lost := conformance.Usable(t, events)
			if lost != want {
				t.Errorf("%d unusable items, want %d", lost, want)
			}
			checkEvents(t, events)
			testkit.GoldenJSON(t, "normalize_"+name, events)
		})
	}
	events, _ := jira.IssueChanged{}.Normalize(normalizeCtx(), readPage(t, "kinds"))
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
	}
	want := []string{jira.EventCreated, jira.EventUpdated, jira.EventClosed, jira.EventReopened, jira.EventCommented,
		jira.EventUpdated, jira.EventUpdated, jira.EventClosed, jira.EventUpdated}
	if !slices.Equal(types, want) {
		t.Fatalf("types %v, want %v", types, want)
	}
	for _, typ := range (jira.IssueChanged{}).Spec().Events {
		if !slices.Contains(types, typ) {
			t.Errorf("no fixture produces %s", typ)
		}
	}
}

// checkEvents checks what every event must satisfy: a type of the kind, the item type and id the op's identity
// gives (so the event's item reference equals the op's), a version, an item in the search op's shape, no deletion.
func checkEvents(t *testing.T, events []kit.Event) {
	t.Helper()
	m := loadManifest(t)
	spec := jira.IssueChanged{}.Spec()
	search := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "atlassian.jira.issue.search" })]
	for _, e := range events {
		if !slices.Contains(spec.Events, e.Type) {
			t.Errorf("event type %s is not the kind's", e.Type)
		}
		if _, err := latency.ClassOf(e.Type); err != nil {
			t.Errorf("event type %s: %v", e.Type, err)
		}
		if e.Subject.Type != search.Identity.Type || e.Deleted || !m.Watches[spec.Kind].VersionShown(e.Version, e.Subject.ID) || e.Time.IsZero() {
			t.Errorf("event %+v", e)
		}
		ids, err := manifest.ItemIDs(e.Item, "", search.Identity.ID)
		if err != nil || len(ids) != 1 || ids[0] != e.Subject.ID {
			t.Errorf("item ids %v (%v), subject %s", ids, err, e.Subject.ID)
		}
		var item jira.IssueSummary
		if err := json.Unmarshal(e.Item, &item); err != nil || item.ID != e.Subject.ID || item.ProjectID == "" {
			t.Errorf("item %s: %v", e.Item, err)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_jira_cloud", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version}); err != nil {
			t.Errorf("event id: %v", err)
		}
	}
}

// TestNormalizeRefuses: a page that is not a success or not JSON is an error, never guessed at.
func TestNormalizeRefuses(t *testing.T) {
	for name, page := range map[string]kit.RawPage{
		"status":   {Status: 500, Body: []byte(`{"issues":[]}`)},
		"not_json": {Status: 200, Body: []byte(`<html>`)},
	} {
		if _, err := (jira.IssueChanged{}).Normalize(normalizeCtx(), page); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	events, err := jira.IssueChanged{}.Normalize(normalizeCtx(), kit.RawPage{Status: 200, Body: []byte(`{"issues":[]}`)})
	if err != nil || len(events) != 0 {
		t.Fatalf("empty page: %v %v", events, err)
	}
}

// FuzzNormalize: Normalize never panics on any page, and every event it returns is well-formed.
func FuzzNormalize(f *testing.F) {
	for _, name := range []string{"kinds", "skipped"} {
		b, err := os.ReadFile(filepath.Join("testdata", "pages", name+".json"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"issues":[{"id":"1","fields":{"project":{"id":"1"},"updated":"2026-01-15T10:00:00Z","changelog":null}}]}`))
	f.Add([]byte(`{"issues":null}`))
	left := `{"issues":[{"id":"2","fields":{"project":{"id":"1"},"assignee":{"accountId":"` + fakes.JiraOtherAccountID +
		`"},"reporter":null,"updated":"2026-01-15T10:00:00Z"}}]}`
	f.Add([]byte(left))
	involvements := []string{"", jira.InvolvementAssignee, jira.InvolvementReporter, "watcher", "mentioned"}
	f.Fuzz(func(t *testing.T, b []byte) {
		events, err := jira.IssueChanged{}.Normalize(normalizeCtx(), kit.RawPage{Status: 200, Body: b})
		if err != nil {
			return
		}
		events, _ = conformance.Usable(t, events)
		for _, e := range events {
			if e.Subject.ID == "" || e.Version == "" || !json.Valid(e.Item) || e.Deleted {
				t.Fatalf("event %+v", e)
			}
		}
		// The left path: with the account and each involvement, an event is marked exactly when its version carries
		// the suffix, the mark comes first, and only assignee and reporter watches mark.
		for _, inv := range involvements {
			args := map[string]any{}
			if inv != "" {
				args["involvement"] = inv
			}
			events, err := jira.IssueChanged{}.Normalize(accountCtx(cloudSelf), kit.RawPage{Status: 200, Body: b, Args: args})
			if err != nil {
				return
			}
			for _, e := range events {
				marked := slices.Contains(e.Changes, jira.ChangeLeftInvolvement)
				if marked != (e.Variant == jira.ChangeLeftInvolvement) || strings.Contains(e.Version, "#") ||
					(marked && (e.Changes[0] != jira.ChangeLeftInvolvement ||
						(inv != jira.InvolvementAssignee && inv != jira.InvolvementReporter))) {
					t.Fatalf("involvement %q: event %+v", inv, e)
				}
			}
		}
	})
}

// TestCanonicalize: canonicalizeArgs sends nothing (every case runs on a Ctx that refuses to send, as the gateway's
// watch canonicalisation does): a project is a numeric id (a string or a number), canonical without leading zeros;
// keys and other arguments are refused, as are Data Center connections.
func TestCanonicalize(t *testing.T) {
	env := fakes.Start(t)
	m := loadManifest(t)
	get := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "atlassian.jira.project.get" })]
	ctx := func(conn kit.Connection, cred, variant string) kit.Ctx {
		return noCalls{conformance.NewCtx(context.Background(), m, get, conn,
			&conformance.Backend{Client: env.Client(), Credential: cred, Variant: variant}, testkit.Epoch)}
	}
	cloud := ctx(cloudConn, fakes.JiraCloudCredential, "cloud_token")
	if _, err := (jira.IssueChanged{}).Canonicalize(cloud, map[string]any{"project": "10000"}); !jira.WatchAvailable && err == nil {
		t.Error("a watch was accepted while the kind is not offered")
	}
	kind := struct {
		Canonicalize func(kit.Ctx, map[string]any) (map[string]any, error)
	}{jira.CanonicalizeArgs}
	for name, args := range map[string]map[string]any{
		"string":      {"project": "10000"},
		"zeros":       {"project": "0010000"},
		"number":      {"project": float64(10000)},
		"json_number": {"project": json.Number("10000")},
		"int64":       {"project": int64(10000)},
	} {
		got, err := kind.Canonicalize(cloud, args)
		if err != nil || len(got) != 1 || got["project"] != fakes.JiraProjectKel {
			t.Errorf("%s: %v, %v", name, got, err)
		}
		again, err := kind.Canonicalize(cloud, got)
		if err != nil || again["project"] != got["project"] {
			t.Errorf("%s: not idempotent: %v, %v", name, again, err)
		}
	}
	// A project the account can't browse is accepted without a lookup: its poll is empty (Jira returns nothing it
	// can't show), and Normalize drops any issue of another project (TestNormalizeDropsOtherProjects).
	if got, err := kind.Canonicalize(cloud, map[string]any{"project": fakes.JiraProjectHidden}); err != nil || got["project"] != fakes.JiraProjectHidden {
		t.Errorf("hidden id: %v, %v", got, err)
	}
	for name, args := range map[string]map[string]any{
		"key":              {"project": "KEL"},
		"lower_key":        {"project": "kel"},
		"no_project":       {},
		"zero":             {"project": "0"},
		"too_long":         {"project": "1234567890123456789"},
		"bad_involvement":  {"involvement": "commenter"},
		"involvement_jql":  {"involvement": "assignee = currentUser() OR project = SEC"},
		"involvement_list": {"involvement": []any{"assignee"}},
		"involvement_key":  {"involvement": "assignee", "project": "SEC"},
		"extra":            {"project": "10000", "jql": "x"},
		"fraction":         {"project": 1.5},
		"negative":         {"project": float64(-3)},
		"bool":             {"project": true},
		"not_a_key":        {"project": "KEL-1"},
		"path_escape":      {"project": "../x"},
	} {
		_, err := kind.Canonicalize(cloud, args)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput {
			t.Errorf("%s: err = %v, want invalid_input", name, err)
		}
	}
	for _, inv := range []string{"assignee", "reporter", "watcher", "mentioned"} {
		got, err := kind.Canonicalize(cloud, map[string]any{"involvement": inv})
		if err != nil || len(got) != 1 || got["involvement"] != inv {
			t.Errorf("involvement %s: %v, %v", inv, got, err)
		}
		got, err = kind.Canonicalize(cloud, map[string]any{"involvement": inv, "project": "010000"})
		if err != nil || len(got) != 2 || got["involvement"] != inv || got["project"] != fakes.JiraProjectKel {
			t.Errorf("involvement %s with a project: %v, %v", inv, got, err)
		}
	}
	dc := ctx(serverConn, fakes.JiraServerToken, "server_pat")
	if _, err := kind.Canonicalize(dc, map[string]any{"project": "10000"}); err == nil {
		t.Error("a Data Center connection was accepted")
	}
}

// TestNormalizeDropsOtherProjects: a project watch's page may carry issues of a project only named like the id
// (Jira's JQL falls back to a name when no project has the id); Normalize keeps only the source's project, by the
// arguments the intake passes with the page. An involvement watch keeps every project.
func TestNormalizeDropsOtherProjects(t *testing.T) {
	body := []byte(`{"issues":[` +
		`{"id":"20001","key":"KEL-1","fields":{"summary":"ours","project":{"id":"10000","key":"KEL"},"created":"2026-01-15T10:00:00.000+0000","updated":"2026-01-15T10:00:00.000+0000"}},` +
		`{"id":"30001","key":"OTH-1","fields":{"summary":"a project named 10000","project":{"id":"10077","key":"OTH"},"created":"2026-01-15T10:00:00.000+0000","updated":"2026-01-15T10:00:00.000+0000"}}]}`)
	ids := func(args map[string]any) []string {
		t.Helper()
		evs, err := jira.IssueChanged{}.Normalize(normalizeCtx(), kit.RawPage{Status: 200, Body: body, Args: args})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range evs {
			out = append(out, e.Subject.ID)
		}
		return out
	}
	if got := ids(map[string]any{"project": "10000"}); !slices.Equal(got, []string{"20001"}) {
		t.Errorf("project watch: %v", got)
	}
	if got := ids(map[string]any{"involvement": "assignee"}); !slices.Equal(got, []string{"20001", "30001"}) {
		t.Errorf("involvement watch: %v", got)
	}
}

// noCalls is a Ctx that refuses to send, as the gateway's watch canonicalisation does.
type noCalls struct{ kit.Ctx }

func (noCalls) DoRaw(*kit.Request) (*kit.Response, error) {
	return nil, errors.New("no request may be sent")
}

func (n noCalls) Do(req *kit.Request, _ any) error {
	_, err := n.DoRaw(req)
	return err
}

// TestInvolvementVariants ties the manifest's request variants to the connector: every shape the canonicaliser
// returns has exactly one request, each involvement's JQL is its poll fragment (atlassian.jira.issue.search's, and for
// assignee and reporter also the issues that changed away from the account), and the poll always bounds by updated
// with the cursor.
func TestInvolvementVariants(t *testing.T) {
	spec := loadManifest(t).Watches[jira.KindIssueChanged]
	for _, inv := range []string{"assignee", "reporter", "watcher", "mentioned"} {
		frag, ok := jira.InvolvementPollJQL(inv)
		if !ok || (frag == "") != (inv == "mentioned") {
			t.Fatalf("no fragment for %s", inv)
		}
		for _, args := range []map[string]any{{"involvement": inv}, {"involvement": inv, "project": "10000"}} {
			got, err := pollspec.ForArgs(spec, args)
			if err != nil {
				t.Fatalf("%v: %v", args, err)
			}
			want := `updated >= "{cursor.since}" ORDER BY updated ASC`
			if frag != "" {
				want = frag + " AND " + want
			}
			if _, ok := args["project"]; ok {
				want = "project = {args.project} AND " + want
			}
			if jql := got.Request.Query["jql"]; jql != want {
				t.Errorf("%v: jql %q, want %q", args, jql, want)
			}
		}
	}
	if got, err := pollspec.ForArgs(spec, map[string]any{"project": "10000"}); err != nil || got.Request.Query["jql"] != spec.Request.Query["jql"] {
		t.Errorf("project only: %v, %v", got.Request.Query["jql"], err)
	}
	if _, err := pollspec.ForArgs(spec, map[string]any{"involvement": "commenter"}); err == nil {
		t.Error("an unknown involvement filled a request")
	}
}

// TestGenericWatchConformance runs atlassian.jira.issue.changed's poll spec (relative-minute since, start_s) through the
// broker's poll executor (pkg/pollspec) against the Cloud fake, whose JQL dates are in the account's time zone, at
// the slowest pace the caps allow: each scripted change arrives once, as its event, within its class's cap, and no
// request leaves the fence or the kind's read routes.
func TestGenericWatchConformance(t *testing.T) {
	cs := []watchChange{
		{fakes.Change{Kind: fakes.ChangeCreate, Target: "KEL", ID: "KEL-50", Data: map[string]any{"summary": "Uploads stall"}}, jira.EventCreated},
		{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-50", Data: map[string]any{"body": "Same here."}}, jira.EventCommented},
		{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-50", Data: map[string]any{"summary": "Uploads stall on large files"}}, jira.EventUpdated},
	}
	runWatch(t, map[string]any{"project": fakes.JiraProjectKel}, cs)
}

// TestGenericWatchConformanceInvolvement runs the involvement variants the same way: the account's issues across
// projects arrive, other issues don't.
func TestGenericWatchConformanceInvolvement(t *testing.T) {
	mention := "[~accountid:" + fakes.JiraAccountID + "] please check"
	t.Run("assignee", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "assignee"}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeCreate, Target: "OPS", ID: "OPS-50", Data: map[string]any{"summary": "Rotate keys", "assignee": fakes.JiraHandle}}, jira.EventCreated},
			{fakes.Change{Kind: fakes.ChangeCreate, Target: "KEL", ID: "KEL-51", Data: map[string]any{"summary": "Not mine"}}, ""},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-1", Data: map[string]any{"body": "Any news?"}}, jira.EventCommented},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-2", Data: map[string]any{"body": "Unassigned."}}, ""},
		})
	})
	t.Run("mentioned", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "mentioned"}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-2", Data: map[string]any{"body": mention}}, jira.EventCommented},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-4", Data: map[string]any{"body": "No mention here."}}, ""},
		})
	})
	// A mention written in Cloud's new issue view, which "comment ~ currentUser()" can't find
	// (JRACLOUD-72207), arrives too, across the site and in a project; a comment mentioning someone else doesn't.
	t.Run("mentioned_new_view", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "mentioned"}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-4", Data: map[string]any{"body": mention, "view": "new"}}, jira.EventCommented},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-5", Data: map[string]any{"body": "[~accountid:" + fakes.JiraOtherAccountID + "] yours", "view": "new"}}, ""},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-1", Data: map[string]any{"body": "No mention here."}}, ""},
		})
	})
	t.Run("mentioned_in_project_new_view", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "mentioned", "project": fakes.JiraProjectKel}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-3", Data: map[string]any{"body": mention, "view": "new"}}, jira.EventCommented},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "OPS-1", Data: map[string]any{"body": mention, "view": "new"}}, ""},
		})
	})
	t.Run("watcher_in_project", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "watcher", "project": fakes.JiraProjectOps}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "OPS-1", Data: map[string]any{"summary": "Renew the TLS certificates now"}}, jira.EventUpdated},
			{fakes.Change{Kind: fakes.ChangeCreate, Target: "OPS", ID: "OPS-51", Data: map[string]any{"summary": "Watched", "watchers": []any{fakes.JiraHandle}}}, jira.EventCreated},
			{fakes.Change{Kind: fakes.ChangeCreate, Target: "KEL", ID: "KEL-52", Data: map[string]any{"summary": "Watched elsewhere", "watchers": []any{fakes.JiraHandle}}}, ""},
		})
	})
}

// left marks, in runWatch's expectations, an event with jira.ChangeLeftInvolvement in its changes (runWatch compares
// the mark as the event's version: "left" or "plain").
const left = "+left"

// cloudSelf is the Cloud fake account's /self, the connection's pinned account (kit.Connection.Account).
const cloudSelf = "https://" + fakes.HostAtlassianCloud + "/rest/api/2/user?accountId=" + fakes.JiraAccountID

// accountCtx is the Ctx the intake gives Normalize: the connection with its pinned account; it must not send.
func accountCtx(account string) kit.Ctx { return acctCtx{failCtx{context.Background()}, account} }

type acctCtx struct {
	failCtx
	account string
}

func (c acctCtx) Connection() kit.Connection {
	conn := cloudConn
	conn.Account = c.account
	return conn
}

// TestGenericWatchConformanceLeftInvolvement: an assignee or reporter watch reports an issue that leaves the
// account's involvement as an update marked left_involvement; a change to it while the departure is still inside
// the poll's window (from the previous poll's cursor less the overlap) is reported marked too, and once the
// departure is behind the window nothing is; an issue reassigned to the account arrives as an ordinary update, and a
// watcher removed is not seen (Jira keeps no history of watchers).
func TestGenericWatchConformanceLeftInvolvement(t *testing.T) {
	t.Run("assignee", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "assignee"}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-1", Data: map[string]any{"assignee": fakes.JiraOtherHandle}}, jira.EventUpdated + left},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-1", Data: map[string]any{"body": "Taking it over."}}, jira.EventCommented + left},
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-4", Data: map[string]any{"assignee": fakes.JiraHandle}}, jira.EventUpdated},
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-5", Data: map[string]any{"assignee": ""}}, jira.EventUpdated + left},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-1", Data: map[string]any{"body": "Done with it."}}, ""},
		})
	})
	t.Run("reporter_in_project", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "reporter", "project": fakes.JiraProjectKel}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-3", Data: map[string]any{"body": "Handing this over."}}, jira.EventCommented},
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-3", Data: map[string]any{"reporter": fakes.JiraOtherHandle}}, jira.EventUpdated + left},
			{fakes.Change{Kind: fakes.ChangeComment, ID: "KEL-3", Data: map[string]any{"body": "Not ours any more."}}, jira.EventCommented + left},
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "KEL-2", Data: map[string]any{"summary": "Someone else's"}}, ""},
		})
	})
	t.Run("watcher", func(t *testing.T) {
		runWatch(t, map[string]any{"involvement": "watcher"}, []watchChange{
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "OPS-1", Data: map[string]any{"watchers": []any{fakes.JiraOtherHandle}}}, ""},
			{fakes.Change{Kind: fakes.ChangeUpdate, ID: "OPS-1", Data: map[string]any{"summary": "Renew them"}}, ""},
		})
	})
}

// TestNormalizeLeftInvolvement: an assignee or reporter watch's issue that is no longer the account's is marked
// left_involvement with its own version; the account's own issues, other watches' issues and every issue while the
// account is unknown are not.
func TestNormalizeLeftInvolvement(t *testing.T) {
	issue := func(id, assignee, reporter string) string {
		user := func(acc string) string {
			if acc == "" {
				return "null"
			}
			return `{"accountId":"` + acc + `","displayName":"x"}`
		}
		return `{"id":"` + id + `","key":"KEL-` + id + `","fields":{"summary":"s","project":{"id":"10000"},` +
			`"assignee":` + user(assignee) + `,"reporter":` + user(reporter) + `,` +
			`"created":"2026-01-14T10:00:00.000+0000","updated":"2026-01-15T10:00:00.000+0000"},` +
			`"changelog":{"histories":[{"author":{"accountId":"` + fakes.JiraOtherAccountID + `"},"created":"2026-01-15T10:00:00.000+0000",` +
			`"items":[{"field":"assignee","from":"` + fakes.JiraAccountID + `","to":"` + fakes.JiraOtherAccountID + `"}]}]}}`
	}
	me, other := fakes.JiraAccountID, fakes.JiraOtherAccountID
	body := []byte(`{"issues":[` + issue("1", me, other) + `,` + issue("2", other, me) + `,` + issue("3", "", other) + `]}`)
	marked := func(account string, args map[string]any) map[string]string {
		t.Helper()
		evs, err := jira.IssueChanged{}.Normalize(accountCtx(account), kit.RawPage{Status: 200, Body: body, Args: args})
		if err != nil || len(evs) != 3 {
			t.Fatalf("%v, %v", evs, err)
		}
		out := map[string]string{}
		for _, e := range evs {
			if got := slices.Contains(e.Changes, jira.ChangeLeftInvolvement); got != (e.Variant != "") || e.Version != "2026-01-15T10:00:00.000+0000" {
				t.Errorf("account %q, args %v, issue %s: changes %v, version %s", account, args, e.Subject.ID, e.Changes, e.EventVersion())
			} else if got {
				out[e.Subject.ID] = e.EventVersion()
			}
		}
		return out
	}
	const v = "2026-01-15T10:00:00.000+0000#left_involvement"
	for name, tc := range map[string]struct {
		account string
		args    map[string]any
		want    map[string]string
	}{
		"assignee":            {cloudSelf, map[string]any{"involvement": "assignee"}, map[string]string{"2": v, "3": v}},
		"assignee_in_project": {cloudSelf, map[string]any{"involvement": "assignee", "project": "10000"}, map[string]string{"2": v, "3": v}},
		"reporter":            {cloudSelf, map[string]any{"involvement": "reporter"}, map[string]string{"1": v, "3": v}},
		"watcher":             {cloudSelf, map[string]any{"involvement": "watcher"}, map[string]string{}},
		"project":             {cloudSelf, map[string]any{"project": "10000"}, map[string]string{}},
		"account_unknown":     {"", map[string]any{"involvement": "assignee"}, map[string]string{}},
		"account_not_a_url":   {"%zz", map[string]any{"involvement": "assignee"}, map[string]string{}},
		"account_no_id":       {"https://" + fakes.HostAtlassianCloud + "/rest/api/2/user", map[string]any{"involvement": "assignee"}, map[string]string{}},
		"account_id_twice":    {cloudSelf + "&accountId=" + fakes.JiraAccountID, map[string]any{"involvement": "assignee"}, map[string]string{}},
		"account_id_empty":    {"https://" + fakes.HostAtlassianCloud + "/rest/api/2/user?accountId=", map[string]any{"involvement": "reporter"}, map[string]string{}},
	} {
		if got := marked(tc.account, tc.args); !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// The mark gives the event its own id: a project watch's event of the same update is another event.
	a, _ := jira.IssueChanged{}.Normalize(accountCtx(cloudSelf), kit.RawPage{Status: 200, Body: body, Args: map[string]any{"involvement": "assignee"}})
	p, _ := jira.IssueChanged{}.Normalize(accountCtx(cloudSelf), kit.RawPage{Status: 200, Body: body, Args: map[string]any{"project": "10000"}})
	id := func(e kit.Event) string {
		s, err := eventref.EventID(eventref.Item{Connection: "con_jira_cloud", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.EventVersion()})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if id(a[1]) == id(p[1]) || id(a[0]) != id(p[0]) {
		t.Error("the left event shares its id with the project watch's event, or an unmarked one doesn't")
	}
	checkEvents(t, a)
}

// TestLeftInvolvementFirst: the mark is the event's first change, so the gateway's cap on change names
// (events.MaxChanges, 32) can't cut it while the event keeps its variant, even when the changelog names more fields
// that sort before it.
func TestLeftInvolvementFirst(t *testing.T) {
	var items []string
	for i := range 40 {
		items = append(items, fmt.Sprintf(`{"field":"a%02d","from":"x","to":"y"}`, i))
	}
	body := `{"issues":[{"id":"1","key":"KEL-1","fields":{"summary":"s","project":{"id":"10000"},"assignee":null,` +
		`"created":"2026-01-14T10:00:00.000+0000","updated":"2026-01-15T10:00:00.000+0000"},` +
		`"changelog":{"histories":[{"author":{"accountId":"` + fakes.JiraOtherAccountID + `"},"created":"2026-01-15T10:00:00.000+0000",` +
		`"items":[` + strings.Join(items, ",") + `]}]}}]}`
	evs, err := jira.IssueChanged{}.Normalize(accountCtx(cloudSelf), kit.RawPage{Status: 200, Body: []byte(body),
		Args: map[string]any{"involvement": "assignee"}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("%v, %v", evs, err)
	}
	if e := evs[0]; len(e.Changes) < 33 || e.Changes[0] != jira.ChangeLeftInvolvement || e.Variant != jira.ChangeLeftInvolvement {
		t.Fatalf("changes %v, version %s", e.Changes, e.EventVersion())
	}
}

// watchChange is a scripted change and the event type it must produce ("" for none).
type watchChange struct {
	fc fakes.Change
	ev string
}

// runWatch runs atlassian.jira.issue.changed with args through the generic watch conformance against the Cloud fake: changes
// 70 s apart, from 40 s after the start.
func runWatch(t *testing.T, args map[string]any, cs []watchChange) {
	t.Helper()
	m := loadManifest(t)
	env := fakes.Start(t)
	s := env.Jira.Script
	t0 := s.Clock().Now()
	var changes []fakes.Change
	want := map[time.Time]string{}
	for i, c := range cs {
		c.fc.At = t0.Add(time.Duration(40+70*i) * time.Second)
		changes = append(changes, c.fc)
		want[c.fc.At] = c.ev
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(fakes.JiraCloudCredential))
	rep := watch.Run(t, watch.Case{Manifest: m, Config: map[string]string{"host": fakes.HostAtlassianCloud},
		Kind: jira.KindIssueChanged, Args: args, Client: env.Client(),
		Header: map[string]http.Header{"": {"Authorization": {auth}}}, Script: s, Changes: changes, Prime: true,
		Expect: func(fc fakes.Change) (watch.Event, bool) {
			typ, isLeft := strings.CutSuffix(want[fc.At], left)
			mark := "plain"
			if isLeft {
				mark = "left"
			}
			return watch.Event{Type: typ, ID: fc.ID, Version: mark}, typ != ""
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := jira.IssueChanged{}.Normalize(accountCtx(cloudSelf), kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body, Args: args})
			if err != nil {
				return nil, err
			}
			out := make([]watch.Event, 0, len(evs))
			for _, ev := range evs {
				var it struct {
					Key string `json:"key"`
				}
				_ = json.Unmarshal(ev.Item, &it)
				mark := "plain"
				if slices.Contains(ev.Changes, jira.ChangeLeftInvolvement) {
					mark = "left"
				}
				out = append(out, watch.Event{Type: ev.Type, ID: it.Key, Version: mark})
			}
			return out, nil
		}})
	if rep.Gaps != 0 || rep.Failures != 0 {
		t.Fatalf("report %+v", rep)
	}
}

// TestNormalizeMentioned: a mentioned watch's page (every updated issue, InvolvementPollJQL) yields the issues one of
// whose comments mentions the connection's account, in either view; none while the account is unknown.
func TestNormalizeMentioned(t *testing.T) {
	issue := func(id, body string) string {
		return `{"id":"` + id + `","key":"KEL-` + id + `","fields":{"summary":"s","project":{"id":"10000","key":"KEL"},` +
			`"status":{"name":"Open","statusCategory":{"key":"new"}},"issuetype":{"name":"Task"},` +
			`"created":"2026-12-08T17:00:00.000+0000","updated":"2026-12-08T18:03:00.000+0000",` +
			`"comment":{"comments":[{"id":"1","body":` + strconv.Quote(body) + `,` +
			`"created":"2026-12-08T18:03:00.000+0000","updated":"2026-12-08T18:03:00.000+0000"}]}}}`
	}
	body := `{"issues":[` + issue("1", "[~accountid:"+fakes.JiraAccountID+"] please look") + `,` +
		issue("2", "[~accountid:"+fakes.JiraOtherAccountID+"] yours") + `,` + issue("3", "no mention") + `]}`
	args := map[string]any{"involvement": "mentioned"}
	for _, tc := range []struct {
		account string
		want    []string
	}{{cloudSelf, []string{"1"}}, {"", nil}} {
		evs, err := jira.IssueChanged{}.Normalize(accountCtx(tc.account), kit.RawPage{Status: 200, Body: []byte(body), Args: args})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, ev := range evs {
			got = append(got, ev.Subject.ID)
			if ev.Type != jira.EventCommented {
				t.Errorf("issue %s: type %s, want %s", ev.Subject.ID, ev.Type, jira.EventCommented)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("account %q: issues %v, want %v", tc.account, got, tc.want)
		}
	}
}
