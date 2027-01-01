package e2e

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/loginstate"
)

// TestANameCarriesNoRights: through the real gateway, a connection is renamed and another one gets its old name. Whatever was given to
// the first stays with the first under its new name: an agent's login, a call that waits for a person, and its rules. The second keeps
// its own. A lookup by name that came back somewhere would hand over the rights of one account to another.
func TestANameCarriesNoRights(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	// The second connection holds a person's token: without this kelso refuses it as shared, before its rules are asked.
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/workspace-settings", stepUp: true,
		body: map[string]any{"shared_person_accounts": true}})
	first := w.connectSlack(b, h, "chat", "approve-writes", fakes.SlackBotToken)
	second := w.connectSlack(b, h, "other", "full-access", fakes.SlackUserViewToken)

	cli := w.newCLI("cli")
	cli.login(b)
	device := &agent{w: w, c: w.sdkClient(w.readAgentDir(filepath.Join(cli.dir, "config")))}
	ag, _ := cli.newAgent("helper", "--connections", "chat", "--ttl", "1h")

	// The messages that Slack got with the first connection's account.
	posts := func() (n int) {
		for _, r := range w.fakes.Requests(fakes.HostSlack) {
			if r.Path == "/api/chat.postMessage" && strings.HasSuffix(r.Header.Get("Authorization"), fakes.SlackBotToken) {
				n++
			}
		}
		return n
	}
	held := func(what string, r resp) string {
		t.Helper()
		if r.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s, want 202", what, r.status, r.body)
		}
		var c heldCall
		r.decode(t, &c)
		return c.Approval.ID
	}
	message := map[string]any{"channel": fakes.SlackGeneral, "text": "asked for under the old name"}
	waiting := held("posting before the rename", ag.op("chat", "slack.message.post", message))

	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/rename", stepUp: true,
		params: map[string]string{"connection": first}, body: map[string]any{"label": "team"}})
	// kelso keeps an old name for its connection, so the test gives it away where the gateway keeps it.
	if err := loginstate.NameConnection(t.Context(), w.db, second, "chat"); err != nil {
		t.Fatal(err)
	}

	// The login: it has the first connection, by its new name and by its id, and nothing under the old name.
	for _, ref := range []string{"team", first} {
		if r := ag.op(ref, "slack.channel.list", nil); r.status != http.StatusOK {
			t.Errorf("the agent reads on %s: %d %s", ref, r.status, r.body)
		}
	}
	if r := device.op("chat", "slack.channel.list", nil); r.status != http.StatusOK {
		t.Errorf("the old name doesn't lead to the second connection, so the test shows nothing: %d %s", r.status, r.body)
	}
	for _, ref := range []string{"chat", second} {
		if r := ag.op(ref, "slack.channel.list", nil); r.status != http.StatusForbidden && r.status != http.StatusNotFound {
			t.Errorf("the agent reads on %s, which it was never given: %d %s", ref, r.status, r.body)
		}
	}

	// The call that waits runs on the connection it was asked for.
	b.approve(waiting, "slack.message.post")
	if st := status(ag.wait(waiting)); st != "executed" || posts() != 1 {
		t.Errorf("the approved message: %s, %d sent from the first account", st, posts())
	}

	// The rules: the first connection still asks, the second still doesn't.
	message["text"] = "asked for under the new name"
	held("posting on the renamed connection", device.op("team", "slack.message.post", message))
	if r := device.op("chat", "slack.message.post", message); r.status == http.StatusAccepted {
		t.Errorf("the second connection got the rules of the first with its name: %s", r.body)
	}
	if n := posts(); n != 1 {
		t.Errorf("%d messages sent from the first account, want 1", n)
	}

	// A change takes the id alone: a name could mean another connection by the time it is made.
	disable := func(ref string) resp {
		return b.call(request{method: "POST", route: "/v1/admin/connections/{connection}/disable", params: map[string]string{"connection": ref}})
	}
	if r := disable("chat"); r.status != http.StatusBadRequest {
		t.Errorf("disabling by name: %d %s", r.status, r.body)
	}
	if r := disable(first); r.status/100 != 2 {
		t.Errorf("disabling by id: %d %s", r.status, r.body)
	}
	if r := device.op("chat", "slack.channel.list", nil); r.status != http.StatusOK {
		t.Errorf("the second connection after the first was disabled: %d %s", r.status, r.body)
	}
	if r := ag.op("team", "slack.channel.list", nil); r.status == http.StatusOK {
		t.Error("the first connection still works after it was disabled")
	}
}
