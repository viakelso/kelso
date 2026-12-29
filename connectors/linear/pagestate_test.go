package linear_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
)

func lnIssueJSON(id, team string) string {
	return `{"id":"` + id + `","identifier":"` + team + `-` + id + `","title":"t","team":{"key":"` + team + `"},` +
		`"state":{"name":"Done","type":"completed"},"labels":{"nodes":[],"pageInfo":{"hasNextPage":false}}}`
}

// A page whose more results lie behind a cursor kelso can't carry says service_cap, beside withheld when it left
// items out too; it never reads as whole, and the children page computes no progress from part of the children.
func TestPagesNameAnUncarriableCursor(t *testing.T) {
	m := loadManifest(t)
	long := strings.Repeat("c", kit.MaxServiceCursorLen+1)
	children := func(nodes string, cursor string) string {
		return `{"data":{"issue":{"team":{"key":"ENG"},"children":{"nodes":[` + nodes + `],"pageInfo":{"hasNextPage":true,"endCursor":"` + cursor + `"}}}}}`
	}
	for _, tc := range []struct {
		name, body string
		omitted    float64
		want       string
	}{
		{"a long cursor", children(lnIssueJSON("2", "ENG"), long), 0, `["service_cap"]`},
		{"no cursor", children(lnIssueJSON("2", "ENG"), ""), 0, `["service_cap"]`},
		{"withheld, then a long cursor", children(lnIssueJSON("2", "ENG")+","+lnIssueJSON("3", "OPS"), long), 1, `["withheld","service_cap"]`},
	} {
		out, err := conformance.InvokeCanned(t, linear.Connector(), m, conformance.CannedConn{}, "linear.issue.children.list", `{"issue":"ENG-1"}`,
			conformance.Canned{"/graphql": tc.body})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if out["complete"] != false || out["next"] != nil || out["progress"] != nil || reasons(out) != tc.want || omitted(out) != tc.omitted {
			t.Errorf("%s: %v", tc.name, out)
		}
	}
	// The same for a team's issues, and an issue of another team is withheld.
	body := `{"data":{"issues":{"nodes":[` + lnIssueJSON("2", "ENG") + `,` + lnIssueJSON("3", "OPS") + `],"pageInfo":{"hasNextPage":true,"endCursor":"` + long + `"}}}}`
	out, err := conformance.InvokeCanned(t, linear.Connector(), m, conformance.CannedConn{}, "linear.issue.list", `{"team":"ENG"}`, conformance.Canned{"/graphql": body})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld","service_cap"]` || omitted(out) != 1 || len(out["items"].([]any)) != 1 {
		t.Errorf("issue list: %v %v", err, out)
	}
	// A page with a cursor kelso carries is not complete and has no reason: next says it.
	body = `{"data":{"issues":{"nodes":[` + lnIssueJSON("2", "ENG") + `],"pageInfo":{"hasNextPage":true,"endCursor":"abc"}}}}`
	out, err = conformance.InvokeCanned(t, linear.Connector(), m, conformance.CannedConn{}, "linear.issue.list", `{"team":"ENG"}`, conformance.Canned{"/graphql": body})
	if err != nil || out["complete"] != false || out["next"] == nil || out["incomplete"] != nil {
		t.Errorf("a carried cursor: %v %v", err, out)
	}
}

func reasons(out map[string]any) string {
	r, _ := out["incomplete"].([]any)
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = `"` + x.(string) + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func omitted(out map[string]any) float64 {
	n, _ := out["omitted"].(float64)
	return n
}
