package notion_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

func blocks(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = "line " + strconv.Itoa(i)
	}
	b, _ := json.Marshal(ls)
	return string(b)
}

// max_items: declared as the connector applies it, and it bounds the blocks one append sends; Notion's own 100 a
// request stays in the input schema whatever the setting says.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	conformance.CountSettings(t, notion.ID, notion.Major, m, nil, map[string]int{"max_items": notion.DefaultMaxItems})
	page := `"page":"00000000-0000-4000-8000-000000000001"`
	input := func(n int) string { return `{` + page + `,"blocks":` + blocks(n) + `}` }
	conn := kit.Connection{ID: "con_t", Connector: notion.ID}
	conformance.ItemsSetting(t, notion.Connector(), m, conn, "max_items", notion.DefaultMaxItems, []conformance.ItemsCase{
		{Op: notion.BlockAppend, Field: "blocks", Input: input, Write: true},
	})
	big := conn
	big.Config = map[string]string{"max_items": "1000"}
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.block.append" {
			op = o
		}
	}
	ctx := conformance.NewCtx(t.Context(), m, op, big, nil, time.Time{})
	if _, err := notion.BlockAppend.Invoke(ctx, json.RawMessage(input(101))); err == nil || !strings.Contains(err.Error(), "at most 100") || len(ctx.Asked) != 0 {
		t.Errorf("101 blocks at max_items 1000: %v", err)
	}
}
