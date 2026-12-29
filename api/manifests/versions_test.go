package manifests_test

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
)

// TestVersionTable: design 23's table of item versions names exactly the watch kinds and ops that declare one, with
// the item type, field and order the manifests declare.
func TestVersionTable(t *testing.T) {
	doc, err := os.ReadFile("../../docs/design/23-events-and-watches.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(doc), "| Item type | Where | Watch kinds or ops | Version field | Order | Notes |\n")
	if !ok {
		t.Fatal("design 23 has no table of item versions")
	}
	type row struct{ item, where, field, order string }
	documented := map[string]row{}
	for line := range strings.Lines(table) {
		if !strings.HasPrefix(line, "|") {
			break
		}
		c := strings.Split(line, "|")
		if len(c) != 8 || strings.HasPrefix(c[1], "---") {
			continue
		}
		cell := func(i int) string { return strings.ReplaceAll(strings.TrimSpace(c[i]), "`", "") }
		for name := range strings.SplitSeq(cell(3), ", ") {
			documented[name] = row{cell(1), cell(2), cell(4), cell(5)}
		}
	}
	check := func(name string, want row) {
		if got := documented[name]; got != want {
			t.Errorf("%s: the table says %+v, the manifest %+v", name, got, want)
		}
		delete(documented, name)
	}
	type version struct {
		Type         string `json:"type"`
		Version      string `json:"version"`
		VersionOrder string `json:"version_order"`
	}
	for _, f := range manifests.All() {
		var m struct {
			Ops []struct {
				ID       string  `json:"id"`
				Version  int     `json:"version"`
				Identity version `json:"identity"`
			} `json:"ops"`
			Watches map[string]struct {
				Op   string  `json:"op"`
				Item version `json:"item"`
			} `json:"watches"`
		}
		if err := json.Unmarshal(f.JSON, &m); err != nil {
			t.Fatal(err)
		}
		items := map[string]string{}
		for _, o := range m.Ops {
			items[o.ID+"@"+strconv.Itoa(o.Version)] = o.Identity.Type
			if o.Identity.Version != "" {
				check(o.ID, row{o.Identity.Type, "result", o.Identity.Version, o.Identity.VersionOrder})
			}
		}
		for kind, w := range m.Watches {
			check(kind, row{items[w.Op], "event", w.Item.Version, w.Item.VersionOrder})
		}
	}
	for name := range documented {
		t.Errorf("%s: in the table, but no manifest declares its version", name)
	}
}
