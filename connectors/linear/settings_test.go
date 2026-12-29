package linear_test

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
)

func labelIDs(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = fmt.Sprintf(`"%08x-0000-4000-8000-000000000000"`, i)
	}
	return "[" + strings.Join(ls, ",") + "]"
}

// max_items: declared as the connector applies it, and it bounds the labels a new issue
// sets, and those one update adds and removes.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	conformance.CountSettings(t, linear.ID, linear.Major, m, nil, map[string]int{"max_items": linear.DefaultMaxItems})
	conn := kit.Connection{ID: "con_t", Label: "work", Connector: "linear"}
	conformance.ItemsSetting(t, linear.Connector(), m, conn, "max_items", linear.DefaultMaxItems, []conformance.ItemsCase{
		{Op: linear.IssueCreate, Field: "labels", Input: func(n int) string { return `{"team":"ENG","title":"x","labels":` + labelIDs(n) + `}` }, Write: true},
		{Op: linear.IssueLabelsUpdate, Field: "add", Input: func(n int) string { return `{"issue":"ENG-1","add":` + labelIDs(n) + `}` }, Write: true},
		{Op: linear.IssueLabelsUpdate, Field: "remove", Input: func(n int) string { return `{"issue":"ENG-1","remove":` + labelIDs(n) + `}` }, Write: true},
	})
}
