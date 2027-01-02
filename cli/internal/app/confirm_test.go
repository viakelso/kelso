package app

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// addAtlassian lists a Jira connector in group whose fence takes the host from the config, with Atlassian's cloud as
// the well-known hosts.
func addAtlassian(g *fakegw.Gateway, group string) {
	pattern := "[a-z0-9.-]+"
	g.Connectors.Items = append(g.Connectors.Items, struct {
		BrokerGroup string                      `json:"broker_group"`
		Config      *[]gen.ConnectorConfigField `json:"config,omitempty"`
		Connector   string                      `json:"connector"`
		Fence       *[]string                   `json:"fence,omitempty"`
		Ops         []gen.ConnectorOp           `json:"ops"`
		SignIns     *[]gen.ManagedSignIn        `json:"sign_ins,omitempty"`
		Versions    []string                    `json:"versions"`
	}{BrokerGroup: group, Connector: "atlassian", Versions: []string{"1.5.0"}, Ops: []gen.ConnectorOp{},
		Config: &[]gen.ConnectorConfigField{{Name: "host", Pattern: &pattern, WellKnown: &[]string{"*.atlassian.net"}}},
		Fence:  &[]string{"https://{config.host}/rest/api/2/"}})
}

var createDC = []string{"connections", "create", "--group", "bgr_home", "--connector", "atlassian", "--config", "host=jira.example.com", "--label", "dc-jira"}

func confirmHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.loginAdmin()
	addAtlassian(h.g, "bgr_home")
	h.g.Confirm.After = 2
	return h
}

// The CLI prints what the passkey signs (the host, the fence and the whole ceiling) with the check code, hands the
// passkey step to the browser, and creates with the assertion it got back (28).
func TestConfirmConnection(t *testing.T) {
	h := confirmHarness(t)
	h.tty = true
	r := h.run(createDC...)
	if r.code != 0 || len(h.g.Confirm.Proofs) != 1 || len(h.g.Creates) != 1 {
		t.Fatalf("create: %d %s %s", r.code, r.out, r.err)
	}
	pf := h.g.Confirm.Proofs[0]
	st, _ := base64.RawURLEncoding.DecodeString(pf.Statement)
	code := brokerlocal.ConfirmationCheckCode(brokerlocal.ConfirmationChallenge(st))
	link := h.g.Server.URL + "/confirm-connection/cch_confirm"
	for _, want := range []string{"dc-jira", "atlassian v1", fakegw.ConfirmedConnection, "host", "jira.example.com",
		"https://jira.example.com/rest/api/2/", "https://jira.example.com:8443/rest/api/2/", "access", "read",
		"operations", "*", "raw HTTP", "deny", "5/s, burst 10, 4 at once", fakegw.ConfirmBroker, "valid until", code, link} {
		if !strings.Contains(r.err, want) {
			t.Errorf("the statement shown lacks %q:\n%s", want, r.err)
		}
	}
	if len(r.opened) != 1 || r.opened[0] != link {
		t.Errorf("opened %v", r.opened)
	}
	if h.g.Creates[0].Label != "dc-jira" || !strings.Contains(r.out, fakegw.ConfirmedConnection) {
		t.Errorf("created %+v, printed %s", h.g.Creates[0], r.out)
	}

	// --no-browser prints the link without opening it; --json keeps standard output to the connection.
	r = h.run(append(createDC, "--no-browser", "--json")...)
	if r.code != 0 || len(r.opened) != 0 || !strings.Contains(r.err, link) {
		t.Fatalf("no-browser: %d %v %s", r.code, r.opened, r.err)
	}
	var c gen.Connection
	if err := json.Unmarshal([]byte(r.out), &c); err != nil || c.Id != fakegw.ConfirmedConnection {
		t.Fatalf("json: %v %q", err, r.out)
	}
}

// A statement that isn't the connection asked for is refused before the hand-off: nothing is shown to sign.
func TestConfirmConnectionRefusesAnotherStatement(t *testing.T) {
	for name, edit := range map[string]func(*brokerlocal.ConnectionStatement, *brokerlocal.ConnectionRecord){
		"label":     func(s *brokerlocal.ConnectionStatement, _ *brokerlocal.ConnectionRecord) { s.Label = "other" },
		"connector": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) { r.Connector = "github" },
		"config": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) {
			r.Config = map[string]string{"host": "evil.example.com"}
		},
		"scope": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) {
			r.Scope, r.Owner = brokerlocal.ScopePersonal, "usr_01jotherotherotherotherot1"
		},
		"record id": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) {
			r.ID = "con_01jotherotherotherotherot1"
		},
		"broker": func(s *brokerlocal.ConnectionStatement, _ *brokerlocal.ConnectionRecord) {
			s.Brk = "brk_01jotherotherotherotherot1"
		},
		"expired": func(s *brokerlocal.ConnectionStatement, _ *brokerlocal.ConnectionRecord) { s.Iat, s.Exp = 1_000, 1_100 },
	} {
		t.Run(name, func(t *testing.T) {
			h := confirmHarness(t)
			h.g.Confirm.Edit = edit
			r := h.run(createDC...)
			if r.code == 0 || !strings.Contains(r.err, "confirmation_invalid") || h.g.Confirm.Opened != 0 || len(h.g.Creates) != 0 {
				t.Fatalf("%d %s (opened %d)", r.code, r.err, h.g.Confirm.Opened)
			}
			if strings.Contains(r.err, "Check code") {
				t.Fatal("a check code was shown for a statement the CLI refused")
			}
		})
	}
	t.Run("options challenge", func(t *testing.T) {
		h := confirmHarness(t)
		h.g.Confirm.OptionsChallenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		r := h.run(createDC...)
		if r.code == 0 || !strings.Contains(r.err, "another challenge") || h.g.Confirm.Opened != 0 {
			t.Fatalf("%d %s", r.code, r.err)
		}
	})
}

// An assertion over another challenge, or for another origin, is refused before the create.
func TestConfirmConnectionRefusesAnotherAssertion(t *testing.T) {
	for name, set := range map[string]func(*fakegw.Confirm){
		"challenge": func(c *fakegw.Confirm) { c.AssertionChallenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) },
		"origin":    func(c *fakegw.Confirm) { c.Origin = "https://evil.example.com" },
	} {
		t.Run(name, func(t *testing.T) {
			h := confirmHarness(t)
			set(&h.g.Confirm)
			r := h.run(createDC...)
			if r.code == 0 || !strings.Contains(r.err, "confirmation_invalid") || h.g.Confirm.Opened != 1 || len(h.g.Creates) != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
		})
	}
}

// A gateway without the hand-off (before 28) leads to the web admin or the broker host; an expired hand-off asks to
// run the command again.
func TestConfirmConnectionFallbacks(t *testing.T) {
	h := confirmHarness(t)
	h.g.Confirm.NoHandOff = true
	r := h.run(createDC...)
	if r.code == 0 || !strings.Contains(r.err, "web admin") || !strings.Contains(r.err, "kelso-broker connection add") {
		t.Fatalf("older gateway: %d %s", r.code, r.err)
	}
	h = confirmHarness(t)
	h.g.Confirm.Outcome = "expired"
	r = h.run(createDC...)
	if r.code == 0 || !strings.Contains(r.err, "expired") || len(h.g.Creates) != 0 {
		t.Fatalf("expired: %d %s", r.code, r.err)
	}
}

// On a confirmed broker (27) every create needs an owner's confirmation: the gateway's confirmation_required after
// the step-up leads to the same hand-off, for a connector without a host too.
func TestConfirmConnectionOnAConfirmedBroker(t *testing.T) {
	h := confirmHarness(t)
	h.g.StepUpAfter = 1
	h.g.Confirm.Required = true
	r := h.run("connections", "create", "--group", "bgr_home", "--connector", "github", "--label", "gh")
	if r.code != 0 || len(h.g.Confirm.Proofs) != 1 || len(h.g.Creates) != 1 || !strings.Contains(r.err, "https://api.github.com/") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// The gateway's address compares with a browser's origin as the browser serializes it: lower case, no default port.
func TestWebOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://gw.example.com":           "https://gw.example.com",
		"https://GW.Example.com:443/":      "https://gw.example.com",
		"HTTPS://gw.example.com:443/admin": "https://gw.example.com",
		"https://gw.example.com:8443":      "https://gw.example.com:8443",
		"http://localhost:80":              "http://localhost",
		"http://localhost:8080":            "http://localhost:8080",
		"https://[::1]:443":                "https://[::1]",
		"https://[::1]:8443":               "https://[::1]:8443",
	} {
		if got, err := webOrigin(in); err != nil || got != want {
			t.Errorf("webOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "gw.example.com", "https://"} {
		if _, err := webOrigin(bad); err == nil {
			t.Errorf("webOrigin(%q): no error", bad)
		}
	}
	// An assertion for the browser's origin passes against an address written with a default port and capitals.
	ch := make([]byte, 32)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(ch), "origin": "https://gw.example.com"})
	cred := map[string]any{"response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(cdj)}}
	if err := checkClientData(cred, ch, "https://GW.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if err := checkClientData(cred, ch, "https://gw.example.com:8443"); err == nil {
		t.Fatal("another port passed")
	}
}
