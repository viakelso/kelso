package jira_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCatalog pins the catalog: every op with its kind, risk, effects, idempotency and wire mode (09 Initial
// connectors: jira's reads and the common writes: comment, transition, assignee, labels). Status
// changes that close count as writes with their risk tier, never as reads.
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	reads := []string{
		"atlassian.jira.user.get", "atlassian.jira.user.lookup", "atlassian.jira.project.list", "atlassian.jira.project.get", "atlassian.jira.issue.search", "atlassian.jira.issue.get", "atlassian.jira.issue.children.list",
		"atlassian.jira.issue.remote_link.list", // 1.12.0
		"atlassian.jira.issue.comment.list", "atlassian.jira.issue.transition.list",
		"atlassian.jira.issue.field.list", // field updates (1.2.0)
		"atlassian.jira.attachment.list", "atlassian.jira.attachment.download",
	}
	type w struct {
		risk        int
		effects     []string
		idempotency string
	}
	writes := map[string]w{
		"atlassian.jira.issue.create":         {3, []string{"outward"}, "at_most_once"}, // 1.4.0
		"atlassian.jira.issue.comment.create": {3, []string{"outward"}, "at_most_once"},
		"atlassian.jira.issue.transition":     {3, []string{"outward"}, "natural"},
		"atlassian.jira.issue.assign":         {2, []string{"outward"}, "natural"},
		"atlassian.jira.issue.labels.update":  {2, []string{"outward"}, "natural"},
		"atlassian.jira.issue.update":         {3, []string{"outward"}, "natural"}, // field updates (1.2.0)
		"atlassian.jira.attachment.upload":    {3, []string{"outward"}, "at_most_once"},
	}
	if m.ID != atlassian.ID || !strings.HasPrefix(m.Version, "1.") {
		t.Fatalf("manifest %s %s", m.ID, m.Version)
	}
	var ids []string
	for _, o := range m.Ops {
		if !strings.HasPrefix(o.ID, "atlassian.jira.") {
			continue // another surface's op
		}
		ids = append(ids, o.ID)
		if o.Version != 1 {
			t.Errorf("%s: version %d", o.ID, o.Version)
		}
		if slices.Contains(reads, o.ID) {
			if o.Kind != manifest.KindRead || o.Risk != 1 || len(o.Effects) != 0 {
				t.Errorf("%s: %s risk %d effects %v, want a risk-1 read", o.ID, o.Kind, o.Risk, o.Effects)
			}
			continue
		}
		want, ok := writes[o.ID]
		if !ok {
			t.Errorf("unexpected op %s", o.ID)
			continue
		}
		// A new issue is one exact request on no issue: it reads the project and binds it.
		wire, read, on := manifest.WireMulti, "atlassian.jira.issue.get", "issue"
		if o.ID == "atlassian.jira.issue.create" {
			wire, read, on = manifest.WireSingle, "atlassian.jira.project.get", "issue_type"
		}
		if o.Kind != manifest.KindWrite || o.Risk != want.risk || !slices.Equal(o.Effects, want.effects) ||
			o.Idempotency != want.idempotency || o.Wire != wire {
			t.Errorf("%s: %s risk %d effects %v idempotency %s wire %s", o.ID, o.Kind, o.Risk, o.Effects, o.Idempotency, o.Wire)
		}
		// Every other write reads the issue first (the project check), with a declared read of atlassian.jira.issue.get, or
		// of atlassian.jira.issue.field.list for a field update: its own routes are the write
		// alone, so an approval's grant is the write's.
		if o.ID == "atlassian.jira.issue.update" {
			read = "atlassian.jira.issue.field.list"
		}
		if !slices.Contains(o.Reads, read) || len(o.Routes) != 1 || o.Routes[0].Method == "GET" {
			t.Errorf("%s: reads %v routes %v, want a declared read of %s and the write as its only route", o.ID, o.Reads, o.Routes, read)
		}
		if !slices.Contains(o.Bind, "project") || !slices.Contains(o.Bind, on) {
			t.Errorf("%s: bind %v must name the project and the %s", o.ID, o.Bind, on)
		}
	}
	var goIDs []string
	for _, op := range jira.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(ids, goIDs) {
		t.Errorf("manifest ops %v, Go ops %v", ids, goIDs)
	}
}

// plannedWatch is the watches entry the manifest gets once the poll contract's PollCursor render and start_s reach
// this branch (v1.yaml's comment). Its cursor's render and start_s are not PollCursor fields here yet; decoding
// ignores them.
const plannedWatch = `{
  "op": "atlassian.jira.issue.search@1",
  "request": {"method": "GET", "path": "/search/jql", "query": {
    "jql": "project = {args.project} AND updated >= \"{cursor.since}\" ORDER BY updated ASC",
    "fields": "summary,description,status,issuetype,priority,labels,assignee,reporter,project,created,updated,resolution,resolutiondate,comment,duedate,subtasks,parent",
    "expand": "changelog", "maxResults": "50"}},
  "cursor": {"kind": "since", "from": "/issues/*/fields/updated", "overlap_s": 60, "render": "relative_minutes", "start_s": 120},
  "item": {"list": "/issues", "id": "/id", "version": "/fields/updated", "version_order": "time"},
  "pages": {"style": "cursor", "max": 10, "next": "/nextPageToken", "param": "nextPageToken"},
  "cadence": {"min_s": 30, "default_s": 60, "max_s": 294},
  "events": {"issue.created": "activity", "issue.updated": "activity", "issue.closed": "activity",
    "issue.reopened": "activity", "issue.commented": "comment"},
  "requests_per_poll": 1, "rate_group": "rest"}`

// plannedManifest is the first-party manifest with the planned watch added.
func plannedManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	m := loadManifest(t)
	var w manifest.WatchSpec
	if err := json.Unmarshal([]byte(plannedWatch), &w); err != nil {
		t.Fatal(err)
	}
	m.Watches = map[string]manifest.WatchSpec{jira.KindIssueChanged: w}
	return m
}

// TestWatchGatedOff: until the poll contract reaches this branch (jira.WatchAvailable), the manifest has no
// watches, the connector registers no kind, and v1.yaml's comment carries the planned entry.
func TestWatchGatedOff(t *testing.T) {
	if jira.WatchAvailable {
		t.Skip("the watch is offered")
	}
	if m := loadManifest(t); len(m.Watches) != 0 {
		t.Errorf("manifest watches %v", m.Watches)
	}
	if w := jira.Watches(); len(w) != 0 {
		t.Errorf("connector watches %v", w)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "manifests", "atlassian", "v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"#   atlassian.jira.issue.changed:",
		"#     cursor: { kind: since, from: \"/issues/*/fields/updated\", overlap_s: 60, render: relative_minutes, start_s: 120 }",
		"#     requests_per_poll: 1",
	} {
		if !strings.Contains(string(b), line+"\n") {
			t.Errorf("v1.yaml's planned watch lacks %q", line)
		}
	}
}

// TestManifestLint runs manifest.Lint (which covers the watches section, the rate group's
// assumption and its sources_at_cap arithmetic) on the first-party manifest.
func TestManifestLint(t *testing.T) {
	for _, f := range manifest.Lint(loadManifest(t)) {
		t.Errorf("lint: %+v", f)
	}
	m := plannedManifest(t)
	for _, f := range manifest.Lint(m) {
		t.Errorf("lint with the planned watch: %+v", f)
	}
	if !manifest.SourcesAtCapFits(m, "rest") {
		t.Error("sources_at_cap of rest doesn't fit its poll share at the caps")
	}
}

// TestSourcesAtCap restates the budget arithmetic (23 Cadence, budgets and backoff) for the one watch kind: each
// source polls at least every 60 s (the comment cap of issue.commented), one request per poll, and sources_at_cap
// sources fit the poll share of the group's rate.
func TestSourcesAtCap(t *testing.T) {
	m := plannedManifest(t)
	w := m.Watches[jira.KindIssueChanged]
	c, ok := manifest.KindCap(w)
	if !ok || c.Seconds() != 60 {
		t.Fatalf("kind cap %v, want 60 s (issue.commented)", c)
	}
	g := m.RateGroups[w.RateGroup]
	need := float64(g.SourcesAtCap) * float64(max(w.RequestsPerPoll, 1)) / c.Seconds()
	if budget := g.PollShare * g.RPS; need > budget {
		t.Fatalf("%d sources need %.2f requests/s, the poll share is %.2f", g.SourcesAtCap, need, budget)
	}
	if g.Assumption == "" {
		t.Error("the rate group states no assumption")
	}
}

// TestWatchSpecMatchesManifest checks that the Go side of the watch kind and the planned poll spec agree: kind,
// op, item type, event types with their latency classes, and the fields the poll asks for (the normaliser projects
// the same fields as the op).
func TestWatchSpecMatchesManifest(t *testing.T) {
	m := plannedManifest(t)
	spec := jira.IssueChanged{}.Spec()
	w, ok := m.Watches[spec.Kind]
	if !ok || len(m.Watches) != 1 {
		t.Fatalf("manifest watches %v, want only %s", m.Watches, spec.Kind)
	}
	if w.Op != spec.Op || manifest.ItemType(spec.Kind) != spec.Item {
		t.Errorf("op %s item %s, manifest op %s", spec.Op, spec.Item, w.Op)
	}
	var names []string
	for name, ec := range w.Events {
		names = append(names, name)
		class, err := latency.ClassOf(name)
		if err != nil || string(class) != ec.Class {
			t.Errorf("%s: manifest class %s, vocabulary %s", name, ec.Class, class)
		}
	}
	slices.Sort(names)
	got := slices.Clone(spec.Events)
	slices.Sort(got)
	if !slices.Equal(names, got) {
		t.Errorf("events %v, manifest %v", got, names)
	}
	if w.Request.Query["fields"] != jira.IssueFields {
		t.Errorf("poll fields %q, op fields %q", w.Request.Query["fields"], jira.IssueFields)
	}
	if w.Deletions {
		t.Error("JQL can't see deleted issues; the kind must not claim deletions")
	}
	var args map[string]any
	if err := json.Unmarshal(spec.Args, &args); err != nil {
		t.Fatalf("args schema: %v", err)
	}
	if !strings.Contains(w.Request.Query["jql"], "{args.project}") || !strings.Contains(w.Request.Query["jql"], "{cursor.since}") {
		t.Errorf("jql template %q", w.Request.Query["jql"])
	}
}

// TestMCPToolClasses: Atlassian's MCP tools get their class by name; list* reads (listJiraIssueComments) are reads,
// and a tool no pattern names is an unknown write.
func TestMCPToolClasses(t *testing.T) {
	m := loadManifest(t)
	cases := map[string]string{
		"getJiraIssue": manifest.KindRead, "listJiraIssueComments": manifest.KindRead, "searchJiraIssuesUsingJql": manifest.KindRead,
		"atlassianUserInfo": manifest.KindRead, "createJiraIssue": manifest.KindWrite, "addCommentToJiraIssue": manifest.KindWrite,
	}
	for tool, kind := range cases {
		if c := m.ClassifyTool(tool, nil); c.Kind != kind {
			t.Errorf("%s: %+v, want %s", tool, c, kind)
		}
	}
	if c := m.ClassifyTool("discover", nil); c.By != manifest.ByDefault {
		t.Errorf("an unnamed tool: %+v", c)
	}
}
