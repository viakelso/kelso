package approvals_test

import (
	"encoding/json"
	"maps"
	"testing"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/pkg/manifest"
)

// InputRequests fills each route's path parameters from the input members of the same name (strings as they are,
// integers as written), and leaves out a route with a parameter the input doesn't hold so.
func TestInputRequests(t *testing.T) {
	routes := []manifest.Route{
		{Method: "PATCH", Path: "/repos/{owner}/{name}/issues/{number}"},
		{Method: "GET", Path: "/repos/{owner}/{name}/milestones/{milestone}"},
	}
	for _, c := range []struct {
		input string
		want  []map[string]string
	}{
		{`{"owner":"acme","name":"api","number":7}`, []map[string]string{{"owner": "acme", "name": "api", "number": "7"}}},
		{`{"owner":"acme","name":"api","number":"7","milestone":2}`, []map[string]string{
			{"owner": "acme", "name": "api", "number": "7"}, {"owner": "acme", "name": "api", "milestone": "2"}}},
		{`{"owner":"acme","name":"api","number":7.5}`, nil},
		{`{"owner":"acme","name":["api"],"number":7}`, nil},
		{`[1]`, nil},
	} {
		got := approvals.InputRequests(routes, json.RawMessage(c.input))
		if len(got) != len(c.want) {
			t.Fatalf("%s: %d requests, want %d", c.input, len(got), len(c.want))
		}
		for i, r := range got {
			if !maps.Equal(r.PathParams, c.want[i]) {
				t.Fatalf("%s: request %d params %v, want %v", c.input, i, r.PathParams, c.want[i])
			}
		}
	}
	b, err := approvals.BuildBinding([]string{"owner", "name", "number"},
		approvals.InputRequests(routes[:1], json.RawMessage(`{"owner":"acme","name":"api","number":7}`)))
	if err != nil || !maps.Equal(b.Bind, map[string]string{"owner": "acme", "name": "api", "number": "7"}) || len(b.Absent) != 0 {
		t.Fatalf("%v %+v", err, b)
	}
}
