package policy

import (
	"strings"
	"testing"
)

// The conversion of a stored version keeps what it says, and lists everything it can't convert at once: whoever upgrades
// changes all of it in one go.
func TestConvertByName(t *testing.T) {
	cons := []ConnectionName{{ID: conSlack, Label: "work"}, {ID: conGithub, Label: "code"}}
	got, errs := ConvertByName([]byte(`{"version":1,"rules":[{"id":"a","match":{"connection":{"label":["code"]}},"when":"connection.label == \"work\"","outcome":"ask"}],`+
		`"connections":{"work":{"rules":[{"id":"b","when":"connection.label != \"code\" && op.risk < 3","outcome":"deny"}]}},`+
		`"files":{"max_bytes":104857600}}`), cons)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	doc, _, err := parse(got)
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if doc.Rules[0].Match.Connection.ID[0] != conGithub || doc.Rules[0].When != `connection.id == "`+conSlack+`"` ||
		doc.Connections[conSlack].Rules[0].When != `connection.id != "`+conGithub+`" && op.risk < 3` {
		t.Fatalf("%s", got)
	}
	if !strings.Contains(string(got), "104857600") {
		t.Fatalf("a number changed: %s", got)
	}
	if again, errs := ConvertByName(got, cons); len(errs) > 0 || string(again) != string(got) {
		t.Fatalf("a converted document changed: %v\n%s", errs, again)
	}
	_, errs = ConvertByName([]byte(`{"version":1,"rules":[{"id":"a","when":"connection.label.startsWith(\"w\")"},{"id":"b","when":"connection.label == \"gone\""}],`+
		`"connections":{"work":{"rules":[{"id":"c","when":"connection.label == op.id"}]},"gone":{}}}`), cons)
	if len(errs) != 4 {
		t.Fatalf("%d problems: %v", len(errs), errs)
	}
	for i, want := range []string{"rules[0].when: rule a:", "rules[1].when: rule b:", "connections.work.rules[0].when: rule c:", "connections.gone: no connection"} {
		if !strings.Contains(errs[i].Error(), want) || i < 3 && !strings.Contains(errs[i].Error(), "connection.id") {
			t.Errorf("problem %d: %v", i, errs[i])
		}
	}
	if _, _, errs := convertEntry([]byte(`{"rules":[{"id":"r","when":"connection.label == \"x\""}]}`), cons); len(errs) != 1 {
		t.Errorf("an owner's entry: %v", errs)
	}
}
