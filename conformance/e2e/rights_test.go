package e2e

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/loginstate"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

// connectSlack creates a Slack connection that may read and write with token, and returns its id.
func (w *world) connectSlack(b *browser, h *brokerHost, label, shortcut, token string) string {
	w.t.Helper()
	c := w.createAtGateway(b, "slack", label, shortcut)
	w.sealCredential(b, c.ID, h.sas, token)
	cj, _ := json.Marshal(readWriteCeiling())
	h.cmd(string(cj), "ceiling", "apply", "--connection", c.ID)
	w.waitConnection(b, c.ID, "read_write", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
	return c.ID
}

// TestAgentReadsOneSlackAndWritesTheOther: through the real gateway, one agent's login reads on one Slack account and writes on
// another. The first is refused every change although its policy allows everything, the catalog offers none there, and Slack
// hears nothing of it. A change that waits for a person when the login it was lent from is tightened isn't made, whatever the
// person says.
func TestAgentReadsOneSlackAndWritesTheOther(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	// slack-a holds a person's token: without this kelso refuses it as shared, whatever the agent's login may do.
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/workspace-settings", stepUp: true,
		body: map[string]any{"shared_person_accounts": true}})
	reads, writes := w.connectSlack(b, h, "slack-a", "full-access", fakes.SlackUserViewToken), w.connectSlack(b, h, "slack-b", "approve-writes", fakes.SlackBotToken)

	cli := w.newCLI("cli")
	cli.login(b)
	key, toks := w.readAgentDir(filepath.Join(cli.dir, "config"))
	device := w.sdkClient(key, toks)
	agentKey, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var made struct {
		ID string `json:"id"`
	}
	r := callWith(w, device, "POST", "/v1/agents", map[string]any{"name": "helper", "jkt": agentKey.Thumbprint()}, nil)
	if r.status != http.StatusCreated {
		t.Fatalf("register the agent: %d %s", r.status, r.body)
	}
	r.decode(t, &made)
	lent, err := device.ExchangeForAgent(t.Context(), kelso.AgentExchange{Agent: made.ID, AgentKey: agentKey, Resource: kelso.ResourceAPI, Session: "new",
		Constraints: json.RawMessage(`{"connections":["slack-a","slack-b"],"may":{"slack-a":["read"]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	store := kelso.NewMemoryTokenStore(lent)
	ag := &agent{w: w, id: made.ID, c: w.sdkClientOn(agentKey, store), tokens: store}

	posts := func() int { return w.countRequests(fakes.HostSlack, "POST", "/api/chat.postMessage") }
	message := map[string]any{"channel": fakes.SlackGeneral, "text": "from the helper"}
	refused := func(what string, r resp) {
		t.Helper()
		if r.status != http.StatusForbidden || !strings.Contains(string(r.body), "this login may only read on this connection") ||
			!strings.Contains(string(r.body), `"authorization"`) {
			t.Errorf("%s: %d %s", what, r.status, r.body)
		}
	}
	for _, con := range []string{"slack-a", "slack-b"} {
		if r := ag.op(con, "slack.channel.list", nil); r.status != http.StatusOK {
			t.Errorf("reading on %s: %d %s", con, r.status, r.body)
		}
	}
	refused("posting on slack-a", ag.op("slack-a", "slack.message.post", message))
	var catalog struct {
		Ops []struct {
			ID          string `json:"id"`
			Connections []struct {
				Connection string `json:"connection"`
			} `json:"connections"`
		} `json:"ops"`
	}
	callWith(w, ag.c, "GET", "/v1/catalog", nil, nil).decode(t, &catalog)
	offered := map[string][]string{}
	for _, op := range catalog.Ops {
		for _, c := range op.Connections {
			offered[op.ID] = append(offered[op.ID], c.Connection)
		}
	}
	if !slices.Equal(offered["slack.message.post"], []string{writes}) || !slices.Contains(offered["slack.channel.list"], reads) {
		t.Errorf("offered: posting on %v, listing on %v; %s only reads", offered["slack.message.post"], offered["slack.channel.list"], reads)
	}
	if n := posts(); n != 0 {
		t.Fatalf("%d messages reached Slack", n)
	}

	r = ag.op("slack-b", "slack.message.post", message)
	if r.status != http.StatusAccepted {
		t.Fatalf("posting on slack-b: %d %s, want 202", r.status, r.body)
	}
	var first, second heldCall
	r.decode(t, &first)
	b.approve(first.Approval.ID, "slack.message.post")
	if st := status(ag.wait(first.Approval.ID)); st != "executed" || posts() != 1 {
		t.Fatalf("the approved message: %s, %d reached Slack", st, posts())
	}

	message["text"] = "one more from the helper"
	if r = ag.op("slack-b", "slack.message.post", message); r.status != http.StatusAccepted {
		t.Fatalf("posting again: %d %s, want 202", r.status, r.body)
	}
	r.decode(t, &second)
	// No request tightens a login that exists yet, so the test does it where the gateway keeps it.
	only := []string{"read"}
	if err := loginstate.LimitLender(t.Context(), w.db, ag.id, loginstate.Connection{ID: reads, May: only},
		loginstate.Connection{ID: writes, May: only}); err != nil {
		t.Fatalf("tightening the device's login: %v", err)
	}
	b.approve(second.Approval.ID, "slack.message.post")
	if st := status(ag.wait(second.Approval.ID)); st == "executed" || posts() != 1 {
		t.Errorf("the message approved after the login was tightened: %s, %d reached Slack", st, posts())
	}
	refused("posting on slack-b after that", ag.op("slack-b", "slack.message.post", message))
	if r := ag.op("slack-b", "slack.channel.list", nil); r.status != http.StatusOK {
		t.Errorf("reading on slack-b after that: %d %s", r.status, r.body)
	}
}
