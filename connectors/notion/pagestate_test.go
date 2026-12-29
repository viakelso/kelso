package notion_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/notion"
)

func reasons(out map[string]any) string {
	r, _ := out["incomplete"].([]any)
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = `"` + x.(string) + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// A search answer that is not a page, or names an id that can't go into a path, is withheld; has_more without a
// next_cursor makes the page short (service_cap), never whole.
func TestSearchPagesSayWhy(t *testing.T) {
	m := loadManifest(t)
	page := `{"object":"page","id":"11111111-2222-3333-4444-555555555555","properties":{}}`
	for _, tc := range []struct {
		name, body, want string
		omitted          float64
	}{
		{"a database in a page search", `{"results":[` + page + `,{"object":"database","id":"11111111-2222-3333-4444-555555555556"}],"has_more":false,"next_cursor":null}`, `["withheld"]`, 1},
		{"an unusable id", `{"results":[` + page + `,{"object":"page","id":"../x"}],"has_more":false,"next_cursor":null}`, `["withheld"]`, 1},
		{"has_more without a cursor", `{"results":[` + page + `],"has_more":true,"next_cursor":null}`, `["service_cap"]`, 0},
	} {
		out, err := conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.page.search", `{"query":"x"}`, conformance.Canned{"/search": tc.body})
		n, _ := out["omitted"].(float64)
		if err != nil || out["complete"] != false || out["next"] != nil || reasons(out) != tc.want || n != tc.omitted {
			t.Errorf("%s: %v %v", tc.name, err, out)
		}
	}
	out, err := conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.page.search", `{"query":"x"}`,
		conformance.Canned{"/search": `{"results":[` + page + `],"has_more":false,"next_cursor":null}`})
	if err != nil || out["complete"] != true || out["incomplete"] != nil {
		t.Errorf("whole: %v %v", err, out)
	}
}

// A discussion whose comments Notion says go on without a next_cursor is short (service_cap), not whole.
func TestDiscussionWithoutACursorIsShort(t *testing.T) {
	m := loadManifest(t)
	pg, disc := "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"
	comment := `{"object":"comment","id":"21111111-2222-3333-4444-555555555555","parent":{"type":"page_id","page_id":"` + pg +
		`"},"discussion_id":"` + disc + `","rich_text":[]}`
	for _, tc := range []struct{ more, want string }{{`true`, `["service_cap"]`}, {`false`, `[]`}} {
		out, err := conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.discussion.get", `{"page":"`+pg+`","discussion":"`+disc+`"}`,
			conformance.Canned{"/pages/" + pg: `{"object":"page","id":"` + pg + `","parent":{"type":"workspace"},"properties":{}}`,
				"/comments": `{"results":[` + comment + `],"has_more":` + tc.more + `,"next_cursor":null}`})
		if err != nil || out["complete"] != (tc.more == "false") || out["next"] != nil || reasons(out) != tc.want {
			t.Errorf("has_more %s: %v %v", tc.more, err, out)
		}
	}
}

// Objects name what they left out: a relation without a usable id cuts relations, an append answer with a result
// that is not a block cuts blocks; a discussion withholds a comment Notion answered for another page or a block.
func TestObjectsNameTheirCuts(t *testing.T) {
	m := loadManifest(t)
	pg, disc := "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"
	ref := `{"id":"55555555-5555-4555-8555-555555555555"}`
	page := `{"object":"page","id":"` + pg + `","parent":{"type":"workspace","workspace":true},"properties":{` +
		`"Linked":{"id":"a","type":"relation","relation":[` + ref + `,{"id":"../x"}],"has_more":false}}}`
	out, err := conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.page.get", `{"page":"`+pg+`","fields":"standard"}`,
		conformance.Canned{"/pages/" + pg: page})
	if err != nil {
		t.Fatal(err)
	}
	props, _ := out["properties"].([]any)
	if len(props) != 1 {
		t.Fatalf("properties: %v", out)
	}
	if cut, _ := props[0].(map[string]any)["truncated"].(map[string]any); cut["relations"] != float64(2) {
		t.Errorf("relations: %v", props[0])
	}
	block := `{"object":"block","id":"66666666-6666-4666-8666-666666666666","type":"paragraph","paragraph":{"rich_text":[]}}`
	out, err = conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.block.append", `{"page":"`+pg+`","blocks":["a","b"]}`,
		conformance.Canned{"/pages/" + pg: page, "/blocks/" + pg + "/children": `{"object":"list","results":[` + block + `,{"object":"block","id":"../y"}]}`})
	if err != nil {
		t.Fatal(err)
	}
	if cut, _ := out["truncated"].(map[string]any); cut["blocks"] != float64(2) || len(out["blocks"].([]any)) != 1 {
		t.Errorf("append: %v", out)
	}
	comment := func(id, parent string) string {
		return `{"object":"comment","id":"` + id + `","parent":` + parent + `,"discussion_id":"` + disc + `","rich_text":[]}`
	}
	out, err = conformance.InvokeCanned(t, notion.Connector(), m, conformance.CannedConn{}, "notion.discussion.get", `{"page":"`+pg+`","discussion":"`+disc+`"}`,
		conformance.Canned{"/pages/" + pg: page, "/comments": `{"results":[` +
			comment("21111111-2222-3333-4444-555555555555", `{"type":"page_id","page_id":"`+pg+`"}`) + `,` +
			comment("21111111-2222-3333-4444-555555555556", `{"type":"block_id","block_id":"66666666-6666-4666-8666-666666666666"}`) +
			`],"has_more":false,"next_cursor":null}`})
	if n, _ := out["omitted"].(float64); err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || n != 1 || len(out["items"].([]any)) != 1 {
		t.Errorf("discussion: %v %v", err, out)
	}
}
