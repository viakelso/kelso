package mattermost_test

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/mattermost"
)

func userIDs(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = fmt.Sprintf(`"u%025d"`, i)
	}
	return "[" + strings.Join(ls, ",") + "]"
}

// max_items: declared as the connector applies it, and it bounds the users one user list reads.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	conformance.CountSettings(t, mattermost.ID, mattermost.Major, m, connection.Config, map[string]int{"max_items": mattermost.DefaultMaxItems})
	conformance.ItemsSetting(t, mattermost.Connector(), m, connection, "max_items", mattermost.DefaultMaxItems, []conformance.ItemsCase{
		{Op: mattermost.UserList, Field: "ids", Input: func(n int) string { return `{"ids":` + userIDs(n) + `}` }},
	})
}
