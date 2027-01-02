package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// TestProviderRuleFlow runs a service's rule about AI agents (09 A provider's rule) through the real gateway and broker, with Google
// as the service: before the rule's day a connection that has the sign-in for Google's MCP servers reads there already; from that day
// on a call that has only the API is refused and nothing is sent, and the connection says what the rule takes. A CLI counts as an
// agent until its person states that none is behind it; then it goes by the API.
func TestProviderRuleFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, a broker, Google with one app for its API and its MCP servers, the CLI")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	gmail := w.createAtGateway(b, "google", "gmail", "approve-writes")
	h.cmd("", "connection", "set", gmail.ID, "--config", "one_app=yes")
	h.cmd(fakes.GoogleClient.Secret, "credential", "set", "--connection", gmail.ID, "--slot", "app", "--kind", "app",
		"--client-id", fakes.GoogleClient.ID)
	var begun struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/oauth",
		params: map[string]string{"connection": gmail.ID}, stepUp: true, body: map[string]any{}}).decode(t, &begun)
	w.followOAuth(b, begun.AuthorizeURL)
	cli := w.newCLI("laptop")
	cli.login(b)

	type agents struct {
		Way      string `json:"way"`
		InForce  bool   `json:"in_force"`
		SignedIn *bool  `json:"signed_in"`
	}
	said := func() *agents {
		t.Helper()
		var c struct {
			Abilities struct {
				Agents *agents `json:"agents"`
			} `json:"abilities"`
		}
		b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": gmail.ID}}).decode(t, &c)
		return c.Abilities.Agents
	}
	w.waitConnection(b, gmail.ID, "the sign-in for the MCP servers", func(connection) bool {
		a := said()
		return a != nil && a.SignedIn != nil && *a.SignedIn
	})
	tools := func() int { return w.fakes.GoogleMCP["gmail"].CallCount("get_message") }
	api := func() int {
		return w.countRequests(fakes.HostGmail, "GET", "/gmail/v1/users/me/messages/"+fakes.GmailPlain)
	}
	read := func(wantTool, wantAPI bool) {
		t.Helper()
		byTool, byAPI := tools(), api()
		cli.must("", "call", "google.message.get", "id="+fakes.GmailPlain, "--account", "gmail", "--json")
		if (tools() > byTool) != wantTool || (api() > byAPI) != wantAPI {
			t.Fatalf("read by the tool %d times and by the API %d times, want the tool %t and the API %t", tools()-byTool, api()-byAPI, wantTool, wantAPI)
		}
	}

	step("before the rule's day: the sign-in is there, so the read goes to Google's MCP server")
	if a := said(); a.InForce || a.Way != "tool" {
		t.Fatalf("the connection says %+v", a)
	}
	read(true, false)

	step("from that day on: a send has only the API, so it is refused and nothing is sent")
	w.gwEnv = append(w.gwEnv, "KELSO_E2E_PROVIDER_RULES_FROM=2020-01-01T00:00:00Z") // the last one counts
	w.restartGateway()
	waitFor(t, "the broker to reconnect", 60*time.Second, func() bool { return w.brokerConnected(b, h.id) })
	w.waitConnection(b, gmail.ID, "the rule in force and the sign-in known", func(connection) bool {
		a := said()
		return a != nil && a.InForce && a.SignedIn != nil && *a.SignedIn
	})
	sent := len(w.fakes.Gmail.Sent())
	out, errOut, err := cli.run(`{"to":["bob@example.com"],"subject":"Hi","body":"Hello"}`, "call", "google.message.send", "--account", "gmail", "--input", "-", "--json")
	if err == nil || !strings.Contains(out+errOut, "provider_rule") || !strings.Contains(out+errOut, "Google's rule") {
		t.Fatalf("send: %v\n%s%s", err, out, errOut)
	}
	if n := len(w.fakes.Gmail.Sent()); n != sent {
		t.Fatalf("%d mails went out", n-sent)
	}
	read(true, false)

	step("its person states that no AI agent is behind the CLI: it goes by the API")
	var devices struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/me/devices"}).decode(t, &devices)
	if len(devices.Items) != 1 {
		t.Fatalf("devices: %+v, want the CLI alone", devices)
	}
	b.must(http.StatusNoContent, request{method: "PUT", route: "/v1/me/devices/{principal}/without_agent", params: map[string]string{"principal": devices.Items[0].ID}, stepUp: true})
	read(false, true)
}
