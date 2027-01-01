package google_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// Gmail's quota units by method (https://developers.google.com/workspace/gmail/api/guides/quota, read 2026-12): 6,000 a
// minute for each user and project.
const (
	gmailUnitsPerMinute = 6000
	unitsPerToken       = 2 // users.history.list, which a poll sends and which counts 1
)

// TestGmailStaysWithinItsQuota: no op or raw request takes less from the gmail group than Google charges for it, and the
// group never gives out more in a minute than Google allows. A new op without its units fails here.
func TestGmailStaysWithinItsQuota(t *testing.T) {
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	var m manifest.Manifest
	if err := json.Unmarshal(mf.JSON, &m); err != nil {
		t.Fatal(err)
	}
	g := m.RateGroups["gmail"]
	if most := (g.BurstOf() + 60*g.RPS) * unitsPerToken; most > gmailUnitsPerMinute {
		t.Errorf("up to %g units in a minute, Google allows %d", most, gmailUnitsPerMinute)
	}
	// Units by method and path; where an op asks for less than the whole message, by op.
	units := map[string]int{
		"GET /users/me/messages": 5, "GET /users/me/messages/{id}": 60, "GET /users/me/threads/{id}": 40,
		"GET /users/me/messages/{message}/attachments/{attachment_id}": 20, "POST /users/me/messages/send": 100,
		"GET /users/me/labels": 1, "POST /users/me/messages/{id}/modify": 5, "GET /users/me/history": 2, "GET /users/me/profile": 1,
		"POST /users/me/messages/{id}/trash": 20, "POST /users/me/messages/{id}/untrash": 5,
		"GET /users/me/drafts": 5, "GET /users/me/drafts/{id}": 60, "POST /users/me/drafts": 10, "PUT /users/me/drafts/{id}": 15,
		"DELETE /users/me/drafts/{id}": 10, "POST /users/me/drafts/send": 100,
	}
	metadata := map[string]bool{"google.message.list": true, "google.message.search": true, "google.draft.list": true}
	raw := map[string][]manifest.RouteMatch{}
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			if m.CallRateGroup(op, rt) != "gmail" || rt.Tool != nil { // Google counts its MCP servers apart from the API
				continue
			}
			key := rt.Method + " " + rt.Path
			want, ok := units[key]
			if !ok {
				t.Errorf("%s: %s has no units here: look them up", op.ID, key)
			}
			if metadata[op.ID] && want == 60 {
				want = 20
			}
			if got := manifest.CallRateCost(op, rt) * unitsPerToken; got < want {
				t.Errorf("%s: %s counts %d units, Google charges %d", op.ID, key, got, want)
			}
			raw[key] = append(raw[key], manifest.RouteMatch{Op: op, Route: rt})
		}
	}
	units["GET /users/me/threads/{id}"] = 120 // a raw request may ask for the whole messages
	for key, matches := range raw {
		if _, cost := m.RawMatchRate(matches); cost*unitsPerToken < units[key] {
			t.Errorf("raw %s counts %d units, Google charges up to %d", key, cost*unitsPerToken, units[key])
		}
	}
	if got := m.RawRateCost("/gmail/v1/users/me/messages/batchDelete") * unitsPerToken; got < 50 {
		t.Errorf("raw requests without an op count %d units, batchDelete is 50", got)
	}
}
