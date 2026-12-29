package jira_test

import (
	"encoding/json"
	"strconv"
	"testing"

	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/conformance"
)

func labels(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = "l" + strconv.Itoa(i)
	}
	b, _ := json.Marshal(ls)
	return string(b)
}

// max_items: declared as the connector applies it, and it bounds the labels a new issue sets, and
// those one update adds and removes.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	conformance.CountSettings(t, atlassian.ID, atlassian.Major, m, cloudConn.Config, map[string]int{"max_items": jira.DefaultMaxItems})
	conformance.ItemsSetting(t, atlassian.Connector(), m, cloudConn, "max_items", jira.DefaultMaxItems, []conformance.ItemsCase{
		{Op: jira.IssueCreate, Field: "labels", Input: func(n int) string {
			return `{"project":"10000","issue_type":"10001","summary":"x","labels":` + labels(n) + `}`
		}, Write: true},
		{Op: jira.IssueLabelsUpdate, Field: "add", Input: func(n int) string { return `{` + issue + `,"add":` + labels(n) + `}` }, Write: true},
		{Op: jira.IssueLabelsUpdate, Field: "remove", Input: func(n int) string { return `{` + issue + `,"remove":` + labels(n) + `}` }, Write: true},
	})
}
