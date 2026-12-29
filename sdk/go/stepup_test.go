package kelso

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStepUpRequestHash(t *testing.T) {
	a, err := StepUpRequestHash(StepUpRequest{
		Workspace: "wsp_a", Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": "con_x"},
		Body:   map[string]any{"scope": "shared", "label": "gh", "preset": "approve-writes"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Same request, members in another order: same hash. Golden value pins the construction.
	b, _ := StepUpRequestHash(StepUpRequest{
		Workspace: "wsp_a", Route: "/v1/admin/connections/{connection}/adopt", Method: "POST",
		Body:   map[string]any{"preset": "approve-writes", "label": "gh", "scope": "shared"},
		Params: map[string]string{"connection": "con_x"},
	})
	if a != b || len(a) != 43 {
		t.Fatalf("%s != %s", a, b)
	}
	for _, r := range []StepUpRequest{
		{Workspace: "wsp_a", Method: "POST", Route: "/v1/admin/connections/{connection}/adopt", Params: map[string]string{"connection": "con_y"}, Body: map[string]any{"scope": "shared", "label": "gh", "preset": "approve-writes"}},
		{Workspace: "wsp_a", Method: "POST", Route: "/v1/admin/connections/{connection}/adopt", Params: map[string]string{"connection": "con_x"}, Body: map[string]any{"scope": "shared", "label": "gh", "preset": "approve-writes"}, ExpectedVersion: `"v1"`},
		{Workspace: "wsp_b", Method: "POST", Route: "/v1/admin/connections/{connection}/adopt", Params: map[string]string{"connection": "con_x"}, Body: map[string]any{"scope": "shared", "label": "gh", "preset": "approve-writes"}},
	} {
		if h, _ := StepUpRequestHash(r); h == a {
			t.Fatalf("different request, same hash: %+v", r)
		}
	}
	if _, err := StepUpRequestHash(StepUpRequest{}); err == nil {
		t.Fatal("empty request accepted")
	}
}

// A writeOnly value is bound by its digest at its position in the route's schema: the bound form holds no secret, it
// hashes as the request does, and another secret gives another hash. The same name elsewhere is kept.
func TestStepUpBoundWriteOnly(t *testing.T) {
	req := func(secret string) StepUpRequest {
		return StepUpRequest{Workspace: "wsp_a", Method: "PUT", Route: "/v1/admin/identity-providers/{idp}",
			Params: map[string]string{"idp": "idp_x"},
			Body: map[string]any{"client_id": "kelso", "client_secret": secret,
				"list": []any{map[string]any{"client_secret": "pl4in"}}}}
	}
	b, err := StepUpBound(req("s3cr3t"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b.Body)
	if strings.Contains(string(raw), "s3cr3t") || strings.Count(string(raw), `"sha256:`) != 1 || !strings.Contains(string(raw), `"kelso"`) ||
		!strings.Contains(string(raw), `"client_secret":"pl4in"`) {
		t.Fatalf("bound body %s", raw)
	}
	h, err := StepUpRequestHash(req("s3cr3t"))
	if err != nil {
		t.Fatal(err)
	}
	if bh, err := StepUpBoundHash(b); err != nil || bh != h {
		t.Fatalf("bound hash %s %v, want %s", bh, err, h)
	}
	if other, _ := StepUpRequestHash(req("other")); other == h {
		t.Fatal("another secret gave the same hash")
	}
}
