package gitlab_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCatalog: every op with its kind, risk, effects, flow and idempotency (09 Initial connectors: the common writes
// note, close and reopen, labels, assignees, award emoji). Status changes that close count as writes with their
// risk tier, never as reads.
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	reads := []string{
		"gitlab.user.get", "gitlab.project.list", "gitlab.project.get",
		"gitlab.project.member.list", "gitlab.milestone.get", // names for field updates (1.10.0)
		"gitlab.issue.list", "gitlab.issue.get", "gitlab.issue.note.list",
		"gitlab.mr.list", "gitlab.mr.get", "gitlab.mr.note.list", "gitlab.note.list",
		"gitlab.mr.approvals.get", "gitlab.todo.list",
		"gitlab.mr.pipeline.list", "gitlab.pipeline.job.list", "gitlab.issue.children.list", "gitlab.issue.parent.get", // 1.7.0
		"gitlab.mr.closing_issue.list", // 1.8.0
		"gitlab.upload.get", "gitlab.upload.download", "gitlab.file.get", "gitlab.file.download",
	}
	type w struct {
		risk        int
		flow        []string
		idempotency string
		wire        string
		effects     []string
		bind        []string
	}
	out, item := []string{manifest.EffectOutward}, []string{"project", "iid"}
	state := w{2, nil, "natural", manifest.WireSingle, out, item}
	labels := w{2, []string{"public_sink"}, "natural", manifest.WireSingle, out, item}
	note := w{3, []string{"public_sink"}, "at_most_once", manifest.WireSingle, out, item}
	upload := w{3, []string{"public_sink"}, "at_most_once", manifest.WireMulti, out, []string{"project"}}
	writes := map[string]w{
		"gitlab.upload.create": upload, "gitlab.file.put": upload,
		"gitlab.issue.create": {3, []string{"public_sink"}, "at_most_once", manifest.WireSingle, out, []string{"project"}}, // 1.12.0
		"gitlab.issue.close":  state, "gitlab.issue.reopen": state, "gitlab.issue.assignees.update": state,
		"gitlab.issue.react": state, "gitlab.issue.labels.update": labels, "gitlab.issue.note.create": note,
		"gitlab.mr.close": state, "gitlab.mr.reopen": state, "gitlab.mr.assignees.update": state,
		"gitlab.mr.react": state, "gitlab.mr.labels.update": labels, "gitlab.mr.note.create": note,
		// Approvals and the merge read first (declared reads), so a repeat sends nothing: wire multi.
		// An approval can complete an auto-merge: critical, like the merge.
		"gitlab.mr.approve": {4, nil, "natural", manifest.WireMulti, []string{manifest.EffectOutward, manifest.EffectIrreversible},
			[]string{"project", "iid", "sha"}},
		// The field update reads the issue first (a declared read), so an unchanged field sends nothing: wire multi.
		"gitlab.issue.update": {3, []string{"public_sink", "untrusted_content"}, "natural", manifest.WireMulti, out, item},
		"gitlab.mr.unapprove": {2, nil, "natural", manifest.WireMulti, out, item},
		"gitlab.mr.merge": {4, nil, "natural", manifest.WireMulti, []string{manifest.EffectOutward, manifest.EffectIrreversible},
			[]string{"project", "iid", "sha"}},
		// The account's own to-do list: nobody else sees the change.
		"gitlab.todo.done": {2, nil, "natural", manifest.WireSingle, []string{}, []string{"todo"}},
	}
	if m.ID != gitlab.ID || !strings.HasPrefix(m.Version, "1.") {
		t.Fatalf("manifest %s %s", m.ID, m.Version)
	}
	var ids []string
	for _, o := range m.Ops {
		ids = append(ids, o.ID)
		if o.Version != 1 {
			t.Errorf("%s: version %d", o.ID, o.Version)
		}
		if slices.Contains(reads, o.ID) {
			if o.Kind != manifest.KindRead || o.Risk != 1 || len(o.Effects) != 0 {
				t.Errorf("%s: %s risk %d effects %v, want a read", o.ID, o.Kind, o.Risk, o.Effects)
			}
			continue
		}
		want, ok := writes[o.ID]
		if !ok {
			t.Errorf("unexpected op %s", o.ID)
			continue
		}
		got := w{o.Risk, o.Flow, o.Idempotency, o.Wire, o.Effects, o.Bind}
		if o.Kind != manifest.KindWrite || got.risk != want.risk || !slices.Equal(got.flow, want.flow) ||
			got.idempotency != want.idempotency || got.wire != want.wire || !slices.Equal(got.effects, want.effects) ||
			!slices.Equal(got.bind, want.bind) {
			t.Errorf("%s: %s %+v, want write %+v", o.ID, o.Kind, got, want)
		}
		if o.ID == "gitlab.mr.merge" && !o.TypedOnly {
			t.Errorf("%s is not typed only", o.ID)
		}
	}
	if len(ids) != len(reads)+len(writes) {
		t.Errorf("ops %v", ids)
	}
	var goIDs []string
	for _, op := range gitlab.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(goIDs, ids) {
		t.Errorf("Go ops %v are not in manifest order %v", goIDs, ids)
	}
}

// TestManifestShape: the host comes from config, so a connection can only be set up by the broker's local operator;
// the default slot's fence holds the API only (the REST root and, since 1.4.0, the GraphQL URL). A GitLab.com token must
// never be sent to another host: every OAuth variant signs in at gitlab.com, and only a connection to gitlab.com holds
// its token URL.
func TestManifestShape(t *testing.T) {
	m := loadManifest(t)
	if !manifest.TakesConfig(m) || len(m.Config) != 2 || m.Config[0].Name != "host" || m.Config[1].Name != "max_items" {
		t.Errorf("config %+v", m.Config)
	}
	if got := m.Fence["default"]; len(m.Fence) != 2 || !slices.Equal(got, []string{"https://{config.host}/api/v4/", "https://{config.host}/api/graphql"}) {
		t.Errorf("fence %v", m.Fence)
	}
	for _, v := range m.Auth.Variants {
		if v.Kind != manifest.AuthOAuth2 {
			continue
		}
		if !strings.HasPrefix(v.OAuth.AuthorizeURL, "https://gitlab.com/") || !strings.HasPrefix(v.OAuth.TokenURL, "https://gitlab.com/") {
			t.Errorf("variant %s signs in at %s and %s", v.ID, v.OAuth.AuthorizeURL, v.OAuth.TokenURL)
		}
		for host, want := range map[string]bool{"gitlab.com": true, "gitlab.example.com": false, "gitlab.com.example.com": false} {
			fence, err := manifest.ResolveFence(m, map[string]string{"host": host})
			if err != nil || manifest.OAuthInFence(v.OAuth, fence) != want {
				t.Errorf("variant %s on %s: usable %v, want %v (%v)", v.ID, host, !want, want, err)
			}
		}
	}
	if m.Partitions == nil || m.Partitions.Field != "project" {
		t.Errorf("partitions %+v", m.Partitions)
	}
	fence, err := manifest.ResolveFence(m, map[string]string{"host": "gitlab.example.com"})
	if err != nil || len(fence["default"]) != 2 || fence["default"][0].Host != "gitlab.example.com" ||
		fence["default"][1].Host != "gitlab.example.com" {
		t.Errorf("fence for a self-managed host: %v %v", fence, err)
	}
	for _, bad := range []string{"", "gitlab.com/evil", "gitlab.com:8443", "localhost", "-a.com", "a..com", "GITLAB.COM"} {
		if _, err := manifest.ResolveFence(m, map[string]string{"host": bad}); err == nil {
			t.Errorf("host %q accepted", bad)
		}
	}
	// Every read that returns items declares its identity. The account read has no item, a download's is its file, and a
	// file's only id is its sealed blob_id, another value on every read.
	none := []string{"gitlab.user.get", "gitlab.file.get"}
	for _, o := range m.Ops {
		if o.Kind == manifest.KindRead && !manifest.IsDownload(o) && (o.Identity == nil) != slices.Contains(none, o.ID) {
			t.Errorf("%s: identity %+v", o.ID, o.Identity)
		}
	}
}

// TestFieldMapsScopeEveryProjectOutput: every op whose output carries a project id is scoped to the project, so a
// data rule per project applies to it (10 Data rules), and every free-text path with an author names one.
func TestFieldMapsScopeEveryProjectOutput(t *testing.T) {
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.Content == nil {
			t.Errorf("%s has no field map", o.ID)
			continue
		}
		// Outputs that name nothing but the change: no user, no project id.
		bare := slices.Contains([]string{"gitlab.mr.approve", "gitlab.mr.unapprove", "gitlab.mr.merge"}, o.ID)
		// outputs without a project id (a download's is its target)
		noProject := bare || o.ID == "gitlab.user.get" || strings.HasSuffix(o.ID, ".react") || manifest.IsDownload(o)
		// a project's outputs and the file ops name no user
		namesNoUser := bare || strings.HasPrefix(o.ID, "gitlab.project.") || strings.HasPrefix(o.ID, "gitlab.upload.") || strings.HasPrefix(o.ID, "gitlab.file.") ||
			// pipelines and jobs (GitLab's user and commit author are dropped) and the hierarchy (titles and ids only), 1.7.0
			slices.Contains([]string{"gitlab.mr.pipeline.list", "gitlab.pipeline.job.list", "gitlab.issue.children.list", "gitlab.issue.parent.get"}, o.ID) ||
			o.ID == "gitlab.milestone.get" // a milestone's title and dates, 1.9.0
		if len(o.Content.PII) == 0 && !namesNoUser {
			t.Errorf("%s: no pii paths (every output but a project's names a user)", o.ID)
		}
		if noProject {
			continue
		}
		if o.Content.Scope["project"] == "" {
			t.Errorf("%s: not scoped to the project", o.ID)
		}
		for ft, author := range o.Content.Authors {
			if !slices.Contains(o.Content.FreeText, ft) || author == "" {
				t.Errorf("%s: author of %q", o.ID, ft)
			}
		}
	}
}

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (testdata/catalog.golden); a
// breaking change fails even while goldens are being updated.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(gitlab.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, why := range conformance.CompareSnapshots(prev, next) {
			t.Error("breaking change: " + why)
		}
	}
	testkit.GoldenJSON(t, "catalog", next)
}

// TestWatchKindsMatchManifest: the Go watch kinds are the manifest's watches, each with its read op, the op's item
// identity type, the same event types and an arguments schema that is a JSON object schema.
func TestWatchKindsMatchManifest(t *testing.T) {
	m := loadManifest(t)
	ops := map[string]manifest.Op{}
	for _, o := range m.Ops {
		ops[manifest.OpRef(o)] = o
	}
	var kinds []string
	for _, k := range gitlab.Connector().Watches {
		s := k.Spec()
		kinds = append(kinds, s.Kind)
		w, ok := m.Watches[s.Kind]
		if !ok {
			t.Errorf("%s is not in the manifest", s.Kind)
			continue
		}
		if s.Op != w.Op {
			t.Errorf("%s: op %s, manifest %s", s.Kind, s.Op, w.Op)
		}
		if id := ops[w.Op].Identity; id == nil || id.Type != s.Item || manifest.ItemType(s.Kind) != s.Item {
			t.Errorf("%s: item %s, op identity %+v", s.Kind, s.Item, id)
		}
		if got, want := slices.Sorted(slices.Values(s.Events)), slices.Sorted(maps.Keys(w.Events)); !slices.Equal(got, want) {
			t.Errorf("%s: events %v, manifest %v", s.Kind, got, want)
		}
		var schema map[string]any
		if err := json.Unmarshal(s.Args, &schema); err != nil || schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s: args schema %s", s.Kind, s.Args)
		}
		if w.Deletions {
			t.Errorf("%s reports deletions; GitLab's lists don't show deleted items", s.Kind)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(kinds)), slices.Sorted(maps.Keys(m.Watches))) {
		t.Errorf("Go kinds %v, manifest %v", kinds, slices.Sorted(maps.Keys(m.Watches)))
	}
	// The rate group's sources_at_cap fits its poll share at the caps (also manifest.Lint's rule).
	if !manifest.SourcesAtCapFits(m, "rest") {
		t.Error("sources_at_cap doesn't fit the poll share")
	}
}
