package linear

import (
	"encoding/json"
	"testing"
)

// An issue whose labels Linear pages past the 50 one read asks for names labels in truncated (null: Linear says
// there are more, not how many); one within them names nothing.
func TestIssueLabelsTruncated(t *testing.T) {
	var more, whole lnIssue
	if err := json.Unmarshal([]byte(`{"id":"i1","labels":{"nodes":[{"id":"l1","name":"a"}],"pageInfo":{"hasNextPage":true}}}`), &more); err != nil {
		t.Fatal(err)
	}
	if n, ok := projectIssue(more).Truncated["labels"]; !ok || n != nil {
		t.Errorf("more labels: %v %v", n, ok)
	}
	if err := json.Unmarshal([]byte(`{"id":"i1","labels":{"nodes":[{"id":"l1","name":"a"}],"pageInfo":{"hasNextPage":false}}}`), &whole); err != nil {
		t.Fatal(err)
	}
	if tr := projectIssue(whole).Truncated; tr != nil {
		t.Errorf("whole labels: %v", tr)
	}
}

// A history entry that changed more fields than any fixed number names every one of them.
func TestChangesOfNamesEvery(t *testing.T) {
	m := map[string]any{"id": "h1", "actorId": "u1"}
	var want []string
	for _, c := range "abcdefghijklmnopqrst" {
		m["updated"+string(c-32)+"x"] = true
		want = append(want, string(c)+"x")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if got := changesOf(raw); len(got) != len(want) || got[0] != "ax" || got[len(got)-1] != "tx" {
		t.Errorf("%d changes: %v", len(got), got)
	}
}
