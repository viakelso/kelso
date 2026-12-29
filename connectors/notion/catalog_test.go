package notion_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCatalog pins each op's class in the manifest (09 Initial connectors: pages, databases, blocks
// and comments; comment, property update (status) and append block). Status changes count as writes with their risk
// tier, never as reads.
//
// The catalog: ops with their risk, effects and idempotency.
func TestCatalog(t *testing.T) {
	type class struct {
		kind        string
		risk        int
		effects     string
		idempotency string
	}
	want := map[string]class{
		"notion.page.search":        {"read", 1, "", ""},
		"notion.database.search":    {"read", 1, "", ""},
		"notion.page.get":           {"read", 1, "", ""},
		"notion.database.get":       {"read", 1, "", ""},
		"notion.database.query":     {"read", 1, "", ""},
		"notion.user.get":           {"read", 1, "", ""}, // names for field updates (1.10.0)
		"notion.block.list":         {"read", 1, "", ""},
		"notion.comment.list":       {"read", 1, "", ""},
		"notion.discussion.get":     {"read", 1, "", ""}, // a reply's check
		"notion.block.get":          {"read", 1, "", ""}, // the download's metadata step
		"notion.file.download":      {"read", 1, "", ""},
		"notion.comment.create":     {"write", 3, "outward", "at_most_once"},
		"notion.page.status.update": {"write", 2, "outward", "natural"},
		"notion.page.update":        {"write", 3, "outward", "natural"}, // field updates (1.10.0)
		"notion.block.append":       {"write", 3, "outward", "at_most_once"},
		"notion.file.upload":        {"write", 3, "outward", "at_most_once"},
	}
	m := loadManifest(t)
	if m.ID != notion.ID || !strings.HasPrefix(m.Version, "1.") || len(m.Ops) != len(want) {
		t.Fatalf("manifest %s %s with %d ops, want %d", m.ID, m.Version, len(m.Ops), len(want))
	}
	var ids []string
	for _, o := range m.Ops {
		ids = append(ids, o.ID)
		got := class{o.Kind, o.Risk, strings.Join(o.Effects, ","), o.Idempotency}
		if got != want[o.ID] || o.Version != 1 {
			t.Errorf("%s@%d: %+v, want %+v", o.ID, o.Version, got, want[o.ID])
		}
		// A download op's output is a file, not an item.
		if o.Kind == manifest.KindRead && !manifest.IsDownload(o) && (o.Identity == nil || !strings.HasPrefix(o.Identity.Type, "notion.")) {
			t.Errorf("%s: a read op that returns items declares its identity", o.ID)
		}
		if o.Kind == manifest.KindWrite {
			// Every write reads the page first (the page check) with a declared read of notion.page.get, so
			// its own routes are the write alone and an approval's grant is the write's. Its
			// statement binds the page where the write's request carries it; the rest is bound by the held input.
			// The upload has three routes of its own: the file upload's creation, its bytes, the append.
			routes := 1
			if manifest.IsUpload(o) {
				routes = 3
			}
			if o.Wire != manifest.WireMulti || !slices.Contains(o.Reads, "notion.page.get") || len(o.Routes) != routes || o.Routes[0].Method == "GET" {
				t.Errorf("%s: wire %s reads %v routes %v, want a declared page check and the write as its only route", o.ID, o.Wire, o.Reads, o.Routes)
			}
			if !slices.Equal(o.Bind, []string{"page"}) {
				t.Errorf("%s: bind %v, want [page]", o.ID, o.Bind)
			}
		}
	}
	var goIDs []string
	for _, op := range notion.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(ids, goIDs) {
		t.Errorf("manifest ops %v, Go ops %v", ids, goIDs)
	}
}

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (09 Operation definition: "an
// unannounced breaking change fails the build"): testdata/catalog.golden.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(notion.Connector(), loadManifest(t))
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

// TestFixedVersionHeader: the manifest fixes Notion-Version (the broker sets it on every request, the probe and
// polls included), and no op may send it itself: it is not in the request allow-list.
func TestFixedVersionHeader(t *testing.T) {
	m := loadManifest(t)
	if m.Headers == nil || m.Headers.Fixed["Notion-Version"] != "2022-06-28" {
		t.Fatalf("headers %+v", m.Headers)
	}
	for _, h := range m.Headers.Request {
		if strings.EqualFold(h, "Notion-Version") {
			t.Error("Notion-Version is in the request allow-list; the gateway could pick another version")
		}
	}
	for _, f := range manifest.Lint(m) {
		t.Errorf("lint: %v", f)
	}
}

// TestCanonicalID: every spelling of an id (hyphens or not, any case) canonicalises to the lower-case hyphenated
// form, idempotently; anything else is refused.
func TestCanonicalID(t *testing.T) {
	const want = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	for _, v := range []string{want, strings.ToUpper(want), "1a2b3c4d5e6f4a7b8c9d0e1f2a3b4c5d", "1A2B3C4D5E6F4A7B8C9D0E1F2A3B4C5D"} {
		got, err := notion.CanonicalID(nil, v)
		if err != nil || got != want {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"", "1a2b3c4d", want + "0", "1a2b3c4d-5e6f4a7b8c9d0e1f2a3b4c5d", "1a2b3c4d5e6f4a7b8c9d0e1f2a3b4c5g",
		"https://www.notion.so/Page-1a2b3c4d5e6f4a7b8c9d0e1f2a3b4c5d", "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5K"} {
		if got, err := notion.CanonicalID(nil, v); err == nil {
			t.Errorf("%q: accepted as %q", v, got)
		}
	}
}

// FuzzCanonicalID: the canonical form is accepted by the inputs' pattern and canonicalises to itself.
func FuzzCanonicalID(f *testing.F) {
	f.Add("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")
	f.Add("1A2B3C4D5E6F4A7B8C9D0E1F2A3B4C5D")
	f.Add("ſa2b3c4d5e6f4a7b8c9d0e1f2a3b4c5d")
	f.Fuzz(func(t *testing.T, v string) {
		got, err := notion.CanonicalID(nil, v)
		if err != nil {
			return
		}
		if len(got) != 36 || strings.ToLower(got) != got {
			t.Fatalf("%q → %q", v, got)
		}
		if again, err := notion.CanonicalID(nil, got); err != nil || again != got {
			t.Fatalf("not idempotent: %q → %q → %q %v", v, got, again, err)
		}
		if strings.ReplaceAll(strings.ToLower(v), "-", "") != strings.ReplaceAll(got, "-", "") {
			t.Fatalf("%q → %q changes the digits", v, got)
		}
	})
}
