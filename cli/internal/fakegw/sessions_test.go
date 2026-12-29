package fakegw_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

func signedIn(t *testing.T, g *fakegw.Gateway) *kelso.Client {
	t.Helper()
	key, _ := dpop.Generate()
	c, err := kelso.New(kelso.Config{BaseURL: g.URL(), HTTPClient: g.Client(), Key: key, Tokens: kelso.NewMemoryTokenStore(nil)})
	if err != nil {
		t.Fatal(err)
	}
	da, err := c.StartDeviceAuthorization(t.Context(), "ops:read")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PollDeviceToken(t.Context(), da, func(context.Context, time.Duration) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return c
}

// The fake admits a join only from the family that created the session; an ended session of that family is
// session_ended (409), another family's or an unknown one is invalid_request "outside the lineage".
func TestSessionJoinRefusals(t *testing.T) {
	g := fakegw.Start(t)
	parent := signedIn(t, g)
	sr, err := parent.API().CreateSessionWithResponse(t.Context(), &api.CreateSessionParams{}, api.CreateSessionJSONRequestBody{})
	if err != nil || sr.JSON201 == nil {
		t.Fatalf("%v %v", err, sr)
	}
	ws := sr.JSON201.Id
	agentKey, _ := dpop.Generate()
	x := kelso.AgentExchange{Agent: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", AgentKey: agentKey, Resource: kelso.ResourceAPI, Session: ws}
	if _, err := parent.ExchangeForAgent(t.Context(), x); err != nil {
		t.Fatalf("join: %v", err)
	}
	other := signedIn(t, g) // another family: a parent that signed in again
	var oe *kelso.OAuthError
	if _, err := other.ExchangeForAgent(t.Context(), x); !errors.As(err, &oe) || oe.Code != "invalid_request" ||
		oe.Description != "kelso_session: outside the lineage" {
		t.Fatalf("other family: %v", err)
	}
	g.EndSession(ws)
	if _, err := parent.ExchangeForAgent(t.Context(), x); !errors.As(err, &oe) || oe.Code != "session_ended" || oe.Status != 409 {
		t.Fatalf("ended: %v", err)
	}
	x.Session = "ws_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	if _, err := parent.ExchangeForAgent(t.Context(), x); !errors.As(err, &oe) || oe.Code != "invalid_request" {
		t.Fatalf("unknown: %v", err)
	}
}
