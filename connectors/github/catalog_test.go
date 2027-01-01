package github_test

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/pkg/manifest"
)

// The GitHub catalog: every op with its risk, effects and idempotency; the connector conforms
// (09 Manifest). The full conformance run is TestConformance.
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	reads := []string{
		"github.user.get", "github.repo.list", "github.repo.get", "github.repo.collaborator.permission", "github.issue.list", "github.issue.get",
		"github.issue.comment.list", "github.pull.list", "github.pull.get",
		"github.pull.review.list", "github.notification.list", "github.milestone.get", "github.assignee.get",
		// The account's work across repositories and CI state.
		"github.search.issues", "github.pull.checks.get",
		"github.release.asset.get", "github.release.asset.download", "github.file.get", "github.file.download",
		"github.issue.sub_issue.list", "github.issue.parent.get", // sub-issues (1.9.0)
		"github.pull.closing_issue.list", // links between items (1.11.0)
		"github.repo.activity.list",      // a long read (1.21.0)
		"github.link.resolve",            // a pasted link (1.22.0)
	}
	type w struct {
		risk        int
		effects     []string
		idempotency string
		wire        string
	}
	writes := map[string]w{
		"github.issue.create":         {3, []string{"outward"}, "at_most_once", "single"},
		"github.issue.comment.create": {3, []string{"outward"}, "at_most_once", "single"},
		"github.pull.merge":           {4, []string{"outward", "irreversible"}, "natural", "multi"},
		"github.repo.delete":          {4, []string{"destructive", "irreversible"}, "natural", "single"},
		// The common writes on issues and pull requests.
		"github.issue.close":                   {2, []string{"outward"}, "natural", "single"},
		"github.issue.reopen":                  {2, []string{"outward"}, "natural", "single"},
		"github.issue.update":                  {3, []string{"outward"}, "natural", "multi"},
		"github.issue.label.add":               {2, []string{"outward"}, "natural", "single"},
		"github.issue.label.remove":            {2, []string{}, "natural", "single"},
		"github.issue.assignee.add":            {2, []string{"outward"}, "natural", "single"},
		"github.issue.assignee.remove":         {2, []string{}, "natural", "single"},
		"github.issue.reaction.create":         {2, []string{"outward"}, "natural", "single"},
		"github.issue.comment.reaction.create": {2, []string{"outward"}, "natural", "single"},
		// Reviews.
		"github.pull.review.create": {3, []string{"outward"}, "at_most_once", "single"},
		"github.pull.approve":       {3, []string{"outward", "security"}, "at_most_once", "single"},
		// Uploads.
		"github.release.asset.upload": {3, []string{"outward"}, "at_most_once", "multi"},
		"github.file.put":             {3, []string{"outward"}, "at_most_once", "multi"},
	}
	if m.ID != github.ID || !strings.HasPrefix(m.Version, "1.") {
		t.Fatalf("manifest %s %s", m.ID, m.Version)
	}
	var ids []string
	for _, o := range m.Ops {
		ids = append(ids, o.ID)
		if o.Version != 1 {
			t.Errorf("%s: version %d", o.ID, o.Version)
		}
		if slices.Contains(reads, o.ID) {
			if o.Kind != manifest.KindRead {
				t.Errorf("%s: kind %s, want read", o.ID, o.Kind)
			}
			continue
		}
		want, ok := writes[o.ID]
		if !ok {
			t.Errorf("unexpected op %s", o.ID)
			continue
		}
		got := w{o.Risk, o.Effects, o.Idempotency, o.Wire}
		if o.Kind != manifest.KindWrite || got.risk != want.risk || !slices.Equal(got.effects, want.effects) ||
			got.idempotency != want.idempotency || got.wire != want.wire {
			t.Errorf("%s: %s %+v, want write %+v", o.ID, o.Kind, got, want)
		}
	}
	if len(ids) != len(reads)+len(writes) {
		t.Errorf("ops %v", ids)
	}
	var goIDs []string
	for _, op := range github.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(goIDs, ids) {
		t.Errorf("Go ops %v, manifest ops %v (same order expected)", goIDs, ids)
	}

	// The floor applies to exactly the merge, the approval and the repository delete (07 Floor: "ask me before anything is merged
	// or deleted").
	var floor []string
	for _, o := range m.Ops {
		if slices.ContainsFunc(o.Effects, func(e string) bool { return slices.Contains(manifest.CriticalEffects, e) }) {
			floor = append(floor, o.ID)
		}
	}
	if !slices.Equal(floor, []string{"github.repo.delete", "github.pull.merge", "github.pull.approve"}) {
		t.Errorf("floor ops %v", floor)
	}
	// Floor ops are typed only: their safety checks live in op code, which a raw request would skip.
	for _, o := range m.Ops {
		if slices.Contains(floor, o.ID) && !o.TypedOnly {
			t.Errorf("%s: a floor op must be typed_only", o.ID)
		}
	}
	// "No side doors": ops that also return what another one returns say so (09 covers).
	covers := map[string][]string{
		"github.issue.get": {"github.pull.get"}, "github.issue.list": {"github.pull.list", "github.issue.get"},
		"github.pull.list":         {"github.pull.get"},
		"github.notification.list": {"github.issue.get", "github.pull.get"},
		"github.search.issues":     {"github.issue.get"},
		"github.link.resolve":      {"github.repo.get"},
		"github.repo.activity.list": {"github.issue.list", "github.pull.list", "github.issue.comment.list",
			"github.pull.review.list"},
	}
	// Reads of other issues.
	for _, id := range []string{
		"github.issue.sub_issue.list", "github.issue.parent.get", "github.pull.closing_issue.list",
	} {
		covers[id] = []string{"github.issue.get"}
	}
	for _, o := range m.Ops {
		if !slices.Equal(o.Covers, covers[o.ID]) {
			t.Errorf("%s: covers %v, want %v", o.ID, o.Covers, covers[o.ID])
		}
	}
	// The merge binds its route parameters, the merge body fields and the pinned base.
	for _, o := range m.Ops {
		if o.ID == "github.pull.merge" && !slices.Equal(o.Bind, []string{"owner", "name", "number", "base", "sha", "merge_method"}) {
			t.Errorf("merge bind %v", o.Bind)
		}
		// A review binds its route parameters and the bound body members: the event and the pinned head. Both review
		// ops read the pull request and, like every write, resolve the repository id.
		if o.ID == "github.pull.review.create" && (!slices.Equal(o.Bind, []string{"owner", "name", "number", "event", "commit_id"}) ||
			!slices.Equal(o.Reads, []string{"github.pull.get", "github.repo.get"})) {
			t.Errorf("review bind %v, reads %v", o.Bind, o.Reads)
		}
		if o.ID == "github.pull.approve" && (!slices.Equal(o.Bind, []string{"owner", "name", "number", "commit_id"}) ||
			!slices.Equal(o.Reads, []string{"github.pull.get", "github.repo.get"})) {
			t.Errorf("approve bind %v, reads %v", o.Bind, o.Reads)
		}
		// Only the cross-repository search is explicit (no preset allows it).
		if o.Explicit != (o.ID == "github.search.issues") {
			t.Errorf("%s: explicit %v", o.ID, o.Explicit)
		}
	}
}

// TestManifestShape checks what the broker and the gateway rely on beyond the conformance lint: the identity probe,
// the auth variants, the fence, raw and GraphQL settings, and that write approvals bind every route parameter.
func TestManifestShape(t *testing.T) {
	m := loadManifest(t)
	if a := m.Account; a == nil || a.Probe.Method != "GET" || a.Probe.Path != "/user" || !slices.Equal(a.ID, manifest.Pointers{"/id"}) || a.Label != "/login" {
		t.Errorf("account probe %+v", m.Account)
	}
	var variants []string
	for _, v := range m.Auth.Variants {
		variants = append(variants, v.Kind+"/"+v.ID)
		if v.Header == nil || v.Header.Name != "Authorization" || v.Header.Scheme != "Bearer" {
			t.Errorf("variant %s injects %+v", v.ID, v.Header)
		}
		if v.OAuth != nil && (v.OAuth.PKCE != "S256" || v.OAuth.TokenURL != "https://github.com/login/oauth/access_token") {
			t.Errorf("variant %s oauth %+v", v.ID, v.OAuth)
		}
	}
	if !slices.Equal(variants, []string{"oauth2/oauth_app", "bearer/pat"}) {
		t.Errorf("auth variants %v", variants)
	}
	if !slices.Equal(m.Fence["default"], []string{"https://api.github.com/", "https://api.githubcopilot.com/mcp/"}) ||
		!slices.Equal(m.Fence["oauth"], []string{"https://github.com/login/oauth/access_token"}) || len(m.Fence) != 2 {
		t.Errorf("fence %v", m.Fence)
	}
	if m.Partitions == nil || m.Partitions.Field != "owner" {
		t.Errorf("partitions %+v", m.Partitions)
	}
	// GraphQL is classified by its document, never a templated read POST; raw requests never reach it. A typed read
	// over GraphQL (1.11.0) is a read_post route on the GraphQL path that pins its documents.
	if m.GraphQL == nil || m.GraphQL.Path != "/graphql" {
		t.Errorf("graphql %+v", m.GraphQL)
	}
	for _, p := range m.Raw.Prefixes {
		if strings.HasPrefix(p, "/graphql") {
			t.Errorf("raw prefix %s reaches GraphQL", p)
		}
	}
	for _, o := range m.Ops {
		for _, r := range o.Routes {
			if r.ReadPost && (r.Path != m.GraphQL.Path || len(r.Documents) == 0) {
				t.Errorf("%s: read_post route %s", o.ID, r.Path)
			}
			if o.Kind != manifest.KindWrite {
				continue
			}
			for _, seg := range strings.Split(r.Path, "/") {
				if name, ok := strings.CutPrefix(seg, "{"); ok && !slices.Contains(o.Bind, strings.TrimSuffix(strings.TrimSuffix(name, "}"), "+")) {
					t.Errorf("%s: route %s parameter %s is not bound", o.ID, r.Path, seg)
				}
			}
		}
		if o.Kind == manifest.KindRead && o.Content == nil && o.ID != "github.user.get" &&
			o.ID != "github.repo.collaborator.permission" { // account metadata, no free text
			t.Errorf("%s: a read of repository content declares a field map", o.ID)
		}
	}
}

// TestMCPToolClasses: GitHub's MCP tools get their class by name; a write whose name looks like a read
// (mark_all_notifications_read ends in _read) is a write, and a tool no pattern names is an unknown write.
func TestMCPToolClasses(t *testing.T) {
	m := loadManifest(t)
	cases := map[string]string{
		"get_issue": manifest.KindRead, "list_issues": manifest.KindRead, "search_code": manifest.KindRead,
		"issue_read": manifest.KindRead, "pull_request_read": manifest.KindRead, "ui_get": manifest.KindRead,
		"mark_all_notifications_read": manifest.KindWrite, "issue_write": manifest.KindWrite,
		"delete_file": manifest.KindWrite, "merge_pull_request": manifest.KindWrite, "dismiss_notification": manifest.KindWrite,
	}
	for tool, kind := range cases {
		if c := m.ClassifyTool(tool, nil); c.Kind != kind {
			t.Errorf("%s: %+v, want %s", tool, c, kind)
		}
	}
	if c := m.ClassifyTool("dismiss_notification", nil); c.By != manifest.ByDefault {
		t.Errorf("an unnamed tool: %+v", c)
	}
}
