package fakegw_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

// TestSDKExchangeForAgent runs the SDK's token exchange against the fake, whose independent checker (go-jose)
// validates the device key's proof with ath over the subject token and the agent key's actor token; the agent then
// calls /v1 with the new tokens, which only its key can prove.
func TestSDKExchangeForAgent(t *testing.T) {
	g := fakegw.Start(t)
	g.RequireNonce = true
	device, _ := dpop.Generate()
	c, err := kelso.New(kelso.Config{BaseURL: g.URL(), HTTPClient: g.Client(), Key: device, Tokens: kelso.NewMemoryTokenStore(nil)})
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
	agentKey, _ := dpop.Generate()
	tok, err := c.ExchangeForAgent(t.Context(), kelso.AgentExchange{
		Agent: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", AgentKey: agentKey, Resource: kelso.ResourceAPI,
		Scope: "ops:read", Constraints: json.RawMessage(`{"ttl":"10m"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Exchanges) != 1 {
		t.Fatalf("exchanges = %+v", g.Exchanges)
	}
	x := g.Exchanges[0]
	if x.Agent != "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa" || x.AgentJKT != agentKey.Thumbprint() || x.SubjectJKT != device.Thumbprint() ||
		x.Resource != g.URL()+"/v1" || x.Scope != "ops:read" || x.Constraints != `{"ttl":"10m"}` {
		t.Fatalf("exchange = %+v", x)
	}
	agent, err := kelso.New(kelso.Config{BaseURL: g.URL(), HTTPClient: g.Client(), Key: agentKey, Tokens: kelso.NewMemoryTokenStore(tok)})
	if err != nil {
		t.Fatal(err)
	}
	r, err := agent.API().GetMeWithResponse(t.Context())
	if err != nil || r.JSON200 == nil {
		t.Fatalf("agent call: %v %v", err, r)
	}
	// Agents never get admin or deciding scopes.
	if _, err := c.ExchangeForAgent(t.Context(), kelso.AgentExchange{Agent: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", AgentKey: agentKey, Resource: kelso.ResourceAPI, Scope: "admin:policy"}); err == nil {
		t.Fatal("an agent got admin:policy")
	}
}
