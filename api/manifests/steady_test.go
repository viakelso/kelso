package manifests_test

import (
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
)

// TestSteadyTable: design 09's table of steady account ids has every connector, with the rule its manifest declares.
func TestSteadyTable(t *testing.T) {
	doc, err := os.ReadFile("../../docs/design/09-connectors.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(doc), "| Connector | `account.steady` | `account_id_steady` | Why |\n")
	if !ok {
		t.Fatal("design 09 has no table of steady account ids")
	}
	documented, declared := map[string]string{}, map[string]string{}
	for line := range strings.Lines(table) {
		if !strings.HasPrefix(line, "|") {
			break
		}
		if c := strings.Split(line, "|"); len(c) == 6 && !strings.HasPrefix(c[1], "---") {
			documented[strings.TrimSpace(c[1])] = strings.Trim(c[2], " `")
		}
	}
	for _, f := range manifests.All() {
		var m struct {
			ID      string `json:"id"`
			Account struct {
				Steady string `json:"steady"`
			} `json:"account"`
		}
		if err := json.Unmarshal(f.JSON, &m); err != nil {
			t.Fatal(err)
		}
		declared[m.ID] = m.Account.Steady
	}
	if !maps.Equal(documented, declared) {
		t.Errorf("design 09 says %v, the manifests %v", documented, declared)
	}
}
