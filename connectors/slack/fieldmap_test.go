package slack_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// structured are output field names (the last path element) that hold ids, times, enums or cursors, never text a
// person wrote. Any other string an op returns must be in its field map as free text, an author or a scope.
var structured = []string{"id", "ts", "thread_ts", "time", "edited", "created", "kind", "channel_kind", "subtype", "user", "bot_id",
	"channel", "next", "incomplete", "tz", "updated", "timestamp", "reaction", "team_id", "user_id", "enterprise_id", "emoji",
	"partial", "skipped", "users", "permalink",
	// files: a file reference's op, the file ref, the declared media type, and the gateway's delivery fields
	// of kit.FileResult (content.text and file.name are free text in the field map)
	"op", "file_ref", "type", "key", "deliver", "handle", "url", "expires_at", "class", "fallback", "path", "sha256",
	"file_id",               // uploads: the id of the shared file
	"posts_at", "renews_at", // drafts (1.23.0): when Slack posts a scheduled message, when kelso renews a draft
	"digest", "released", // a draft's text digest (hex) and a renewal's fixed reason for releasing one
	// Whole-history ids, timestamps, cursors and fixed gap enums; title and text remain mapped.
	"continues", "covered_until", "at", "author_association", "changed_at", "parent", "state", "version",
	"ids", "kinds", "what", "resume", "since", "threads_from", "until"}

// stringLeaves lists the paths of every string in an output schema, in the field-map grammar ("items[*].text").
func stringLeaves(t *testing.T, s map[string]any, path string, out map[string]bool) {
	t.Helper()
	types := map[string]bool{}
	switch ty := s["type"].(type) {
	case string:
		types[ty] = true
	case []any:
		for _, x := range ty {
			types[x.(string)] = true
		}
	}
	if _, ok := s["$ref"]; ok {
		t.Fatalf("%s: $ref in an output schema; extend the walker", path)
	}
	switch {
	case types["object"]:
		props, _ := s["properties"].(map[string]any)
		for k, v := range props {
			p := k
			if path != "" {
				p = path + "." + k
			}
			stringLeaves(t, v.(map[string]any), p, out)
		}
	case types["array"]:
		stringLeaves(t, s["items"].(map[string]any), path+"[*]", out)
	case types["string"]:
		out[path] = true
	}
}

// TestFieldMapsCoverOutputs checks each op's field map against its output schema: every free-text, author and
// scope path resolves to a string the op returns, and every string the op returns is mapped or a structured
// field. A typo in a path, or a new projected text field without a field map entry, fails here instead of reaching
// the caller unscreened (10 Field maps).
func TestFieldMapsCoverOutputs(t *testing.T) {
	m := loadManifest(t)
	for _, op := range slack.Connector().Ops {
		d := op.Definition()
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == d.ID && o.Version == d.Version })
		if i < 0 {
			t.Fatalf("%s: not in the manifest", d.ID)
		}
		mo := m.Ops[i]
		var schema map[string]any
		if err := json.Unmarshal(d.OutputSchema, &schema); err != nil {
			t.Fatal(err)
		}
		leaves := map[string]bool{}
		stringLeaves(t, schema, "", leaves)

		mapped := map[string]string{}
		if c := mo.Content; c != nil {
			for _, p := range c.FreeText {
				mapped[p] = "free_text"
			}
			for text, author := range c.Authors {
				if !slices.Contains(c.FreeText, text) {
					t.Errorf("%s: author map names %s, which is not free text", d.ID, text)
				}
				mapped[author] = "author"
			}
			for _, p := range c.Scope {
				if manifest.IsDownload(mo) && strings.HasPrefix(p, "target.") {
					continue // kit.FileResult.Target, filled by the gateway from the descriptor
				}
				mapped[p] = "scope"
			}
			for p := range c.PII {
				if _, ok := mapped[p]; !ok {
					mapped[p] = "pii"
				}
			}
			if c.Conf != nil || (c.Item != nil && !reflect.DeepEqual(*c.Item, manifest.ItemMap{Path: "items[*]"})) {
				t.Errorf("%s: conf or item maps beyond {path: items[*]} are not checked here; extend the test", d.ID)
			}
			if c.Item != nil {
				found := false
				for p := range leaves {
					found = found || strings.HasPrefix(p, "items[*].")
				}
				if !found {
					t.Errorf("%s: item path items[*] holds no output string", d.ID)
				}
			}
		}
		for p, role := range mapped {
			if !leaves[p] {
				t.Errorf("%s: %s path %q is not a string of the output", d.ID, role, p)
			}
		}
		var unmapped []string
		for p := range leaves {
			name := strings.TrimSuffix(p, "[*]") // a list of strings is named by its field
			name = name[strings.LastIndexAny(name, ".]")+1:]
			if _, ok := mapped[p]; !ok && !slices.Contains(structured, name) {
				unmapped = append(unmapped, p)
			}
		}
		sort.Strings(unmapped)
		for _, p := range unmapped {
			t.Errorf("%s: output string %q is neither in the field map nor a structured field", d.ID, p)
		}
		if mo.Kind == manifest.KindRead && len(leaves) > 0 && mo.Content == nil {
			t.Errorf("%s: a read that returns strings has no field map", d.ID)
		}
	}
}
