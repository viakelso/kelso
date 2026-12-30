package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// configuredConnection is the gateway's view of a connection with a host (26 Owner-confirmed connections).
type configuredConnection struct {
	connection
	Config map[string]string `json:"config"`
	Fence  []string          `json:"fence"`
}

// confirmation is what POST /v1/admin/connections/confirmation answers.
type confirmation struct {
	ConnectionID string          `json:"connection_id"`
	Broker       string          `json:"broker"`
	Statement    string          `json:"statement"`
	PublicKey    json.RawMessage `json:"public_key"`
	Fence        []string        `json:"fence"`
}

// TestOwnerConfirmedConnections creates configured-host connections from the admin with the real binaries and the
// fakes: a Jira Cloud site (well-known) with the usual step-up, a Jira Data Center server and a Mattermost server
// with the owner's passkey confirmation, which the broker verifies against the owner passkey it pinned at join. The
// Cloud site and the Mattermost server then reach their host with a sealed credential. A confirmation replayed or
// signed over another statement is refused, and the broker host's `connection add` is unchanged.
func TestOwnerConfirmedConnections(t *testing.T) {
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, enrol the owner's passkey, join a broker: it pins the owner's passkey at join")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	var shown struct {
		Pinned struct {
			RPID      string `json:"rp_id"`
			Approvers []struct {
				User        string `json:"user"`
				Fingerprint string `json:"fingerprint"`
			} `json:"approvers"`
		} `json:"pinned"`
	}
	if err := json.Unmarshal([]byte(h.cmd("", "approvers", "show")), &shown); err != nil || len(shown.Pinned.Approvers) != 1 ||
		shown.Pinned.RPID != "localhost" {
		t.Fatalf("pinned approvers %+v: %v", shown, err)
	}
	group := w.brokerGroup(b)
	body := func(label, host string) map[string]any {
		return map[string]any{"connector": "atlassian", "label": label, "broker_group": group, "scope": "shared",
			"shortcut": "read-only", "config": map[string]string{"host": host}}
	}
	fence := func(host string) string { return "https://" + host + "/rest/api/2/" }
	// Every root of the Atlassian site (jira 1.7.0); a Data Center host gets them too and answers what it has. Atlassian's
	// MCP server (jira 1.8.0) is in every fence too; the broker never sends a Data Center token there (mcp.variants).
	// The MCP sign-in's slot (jira 1.9.0) adds Atlassian's token and client registration endpoints.
	siteFence := func(host string) []string {
		out := []string{"https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3/dcr/register",
			"https://auth.atlassian.com/oauth/token"}
		for _, p := range []string{"/rest/agile/1.0/", "/rest/api/2/", "/rest/api/3/", "/wiki/api/v2/", "/wiki/download/attachments/", "/wiki/rest/api/"} {
			out = append(out, "https://"+host+p)
		}
		return append(out, "https://mcp.atlassian.com/v2/mcp")
	}

	step("Jira Cloud: a well-known host, created with the step-up; the sealed credential reaches the site")
	var cloud configuredConnection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true,
		body: body("jira-cloud", fakes.HostAtlassianCloud)}).decode(t, &cloud)
	if cloud.Config["host"] != fakes.HostAtlassianCloud {
		t.Fatalf("cloud connection %+v", cloud)
	}
	w.waitConnection(b, cloud.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	if acct := w.sealCredential(b, cloud.ID, h.sas, fakes.JiraCloudCredential); !strings.Contains(acct, fakes.JiraAccountID) {
		t.Fatalf("cloud account %q", acct)
	}

	step("Jira Data Center: refused without a confirmation, even with a step-up")
	if r := b.call(request{method: "POST", route: "/v1/admin/connections", stepUp: true, body: body("jira-dc", fakes.HostJiraServer)}); r.status != http.StatusBadRequest ||
		r.m(t)["refusal"] != brokerlocal.CodeFenceRequiresLocal {
		t.Fatalf("without a confirmation: %d %s", r.status, r.body)
	}

	step("Jira Data Center: the owner confirms the exact connection with the passkey; the broker verifies it")
	var conf confirmation
	waitFor(t, "the broker's report of its pinned passkeys", 30*time.Second, func() bool {
		r := b.call(request{method: "POST", route: "/v1/admin/connections/confirmation", body: body("jira-dc", fakes.HostJiraServer)})
		if r.status != http.StatusOK {
			return false
		}
		r.decode(t, &conf)
		return true
	})
	st, err := base64.RawURLEncoding.DecodeString(conf.Statement)
	if err != nil {
		t.Fatal(err)
	}
	// As the admin page does: the statement's own bytes say where the credential goes, and the challenge is theirs.
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || rec.Config["host"] != fakes.HostJiraServer || rec.ID != conf.ConnectionID || stmt.Brk != h.id ||
		!slices.Contains(conf.Fence, fence(fakes.HostJiraServer)) {
		t.Fatalf("statement %+v record %+v: %v", stmt, rec, err)
	}
	var opts struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(conf.PublicKey, &opts) != nil || opts.Challenge != base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(st)) {
		t.Fatal("the options' challenge isn't the statement's")
	}
	proof := map[string]any{"statement": conf.Statement, "credential": b.assertFor(conf.PublicKey).JSON()}
	dcBody := body("jira-dc", fakes.HostJiraServer)
	dcBody["confirmation"] = proof
	var dc configuredConnection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", body: dcBody}).decode(t, &dc)
	if dc.ID != conf.ConnectionID || dc.Config["host"] != fakes.HostJiraServer {
		t.Fatalf("data center connection %+v", dc)
	}
	w.waitConnection(b, dc.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	var got configuredConnection
	b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": dc.ID}}).decode(t, &got)
	if !slices.Equal(got.Fence, siteFence(fakes.HostJiraServer)) {
		t.Fatalf("fence %v", got.Fence)
	}

	step("a self-hosted Mattermost: confirmed the same way; the sealed token reaches only that server")
	mmBody := func(label string) map[string]any {
		return map[string]any{"connector": "mattermost", "label": label, "broker_group": group, "scope": "shared",
			"shortcut": "read-only", "config": map[string]string{"host": fakes.HostMattermost}}
	}
	var mmConf confirmation
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/confirmation", body: mmBody("chat")}).decode(t, &mmConf)
	mm := mmBody("chat")
	mm["confirmation"] = map[string]any{"statement": mmConf.Statement, "credential": b.assertFor(mmConf.PublicKey).JSON()}
	var chat configuredConnection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", body: mm}).decode(t, &chat)
	w.waitConnection(b, chat.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	if acct := w.sealCredential(b, chat.ID, h.sas, fakes.MattermostToken); acct == "" {
		t.Fatal("the Mattermost token pinned no account")
	}

	step("its server changes on the broker host: the account id of the old server is never shown with the new one")
	type accountOf struct {
		Config      map[string]string `json:"config"`
		AccountID   *string           `json:"account_id"`
		AccountHost *string           `json:"account_host"`
	}
	account := func() (a accountOf) {
		b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": chat.ID}}).decode(t, &a)
		return a
	}
	pinned := account()
	if pinned.AccountID == nil || pinned.AccountHost == nil || *pinned.AccountHost != fakes.HostMattermost {
		t.Fatalf("before the change: %+v", pinned)
	}
	const newHost = "chat.example.net"
	move := []string{"connection", "set", chat.ID, "--config", "host=" + newHost}
	if _, errOut, err := w.run("kelso-broker connection set", h.env(), "", bins.broker, move...); err == nil ||
		!strings.Contains(errOut, fakes.HostMattermost) || !strings.Contains(errOut, newHost) || !strings.Contains(errOut, "--account") {
		t.Fatalf("a new server with the old account: %v %s", err, errOut)
	}
	h.cmd("", append(move, "--account", "")...)
	waitFor(t, "the gateway to learn of the new server", 30*time.Second, func() bool {
		a := account()
		if a.AccountID != nil && (a.AccountHost == nil || *a.AccountHost != fakes.HostMattermost) {
			t.Fatalf("account %s shown with another server: %+v", *a.AccountID, a)
		}
		return a.Config["host"] == newHost && a.AccountID == nil
	})

	step("it is disabled on the broker host while the broker is stopped, in spite of its file limits: the gateway learns of it at the next start")
	w.stop(h.run)
	h.cmd("", "connection", "set", chat.ID, "--status", "disabled")
	h.start()
	w.waitConnection(b, chat.ID, "the gateway to learn that it is disabled", func(c connection) bool { return c.Status == "disabled" })

	step("the CLI: kelso connections create for a self-hosted host prints the statement and a check code; the owner confirms it on the hand-off page")
	c := w.newCLI("owner")
	c.login(b)
	c.loginAdmin(b)
	cliDC := c.confirmConnection(b, "connections", "create", "--group", group, "--connector", "atlassian", "--config", "host="+fakes.HostJiraServer,
		"--label", "jira-cli", "--scope", "shared")
	w.waitConnection(b, cliDC, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	var cliGot configuredConnection
	b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": cliDC}}).decode(t, &cliGot)
	if cliGot.Label != "jira-cli" || !slices.Equal(cliGot.Fence, siteFence(fakes.HostJiraServer)) {
		t.Fatalf("the CLI's connection %+v", cliGot)
	}

	step("a replayed confirmation, and an assertion over another statement, are refused")
	again := body("jira-dc-2", fakes.HostJiraServer)
	again["confirmation"] = proof
	if r := b.call(request{method: "POST", route: "/v1/admin/connections", body: again}); r.status != http.StatusBadRequest ||
		r.m(t)["refusal"] != brokerlocal.CodeConfirmationInvalid {
		t.Fatalf("replay under another label: %d %s", r.status, r.body)
	}
	var other confirmation
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/confirmation",
		body: body("jira-dc-3", fakes.HostJiraServer)}).decode(t, &other)
	forged := body("jira-dc-3", fakes.HostJiraServer)
	forged["confirmation"] = map[string]any{"statement": other.Statement, "credential": b.assertFor(conf.PublicKey).JSON()}
	if r := b.call(request{method: "POST", route: "/v1/admin/connections", body: forged}); r.status != http.StatusBadRequest ||
		r.m(t)["refusal"] != brokerlocal.CodeConfirmationInvalid {
		t.Fatalf("assertion over another statement: %d %s", r.status, r.body)
	}

	step("kelso-broker connection add still creates a configured connection on the host")
	var local struct {
		ID string `json:"id"`
	}
	out := h.cmd("", "connection", "add", "--connector", "atlassian", "--config", "host="+fakes.HostJiraServer, "--label", "jira-local",
		"--preset", "read-only")
	if err := json.Unmarshal([]byte(out), &local); err != nil || local.ID == "" {
		t.Fatalf("connection add: %q: %v", out, err)
	}
	w.waitConnection(b, local.ID, "the local connection's report", func(c connection) bool { return c.Status == "pending" })

	step("a change made while the broker is stopped: the gateway learns of it from the broker's next start")
	const movedTo = "jira2.example.net"
	w.stop(h.run)
	h.cmd("", "connection", "set", local.ID, "--config", "host="+movedTo)
	h.start()
	waitFor(t, "the gateway to learn of the change", 30*time.Second, func() bool {
		var c configuredConnection
		b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": local.ID}}).decode(t, &c)
		return c.Config["host"] == movedTo && slices.Contains(c.Fence, fence(movedTo))
	})

	step("the owner adds a passkey: the running broker's show and pin see it without a reconnect, pinned only under its digest")
	u, _ := url.Parse(w.origin)
	phone, err := stack.NewPasskey(w.origin, u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	var add struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/me/passkeys/options"}).decode(t, &add)
	cred, err := phone.Register(add.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/me/passkeys", stepUp: true,
		body: map[string]any{"challenge_id": add.ChallengeID, "name": "phone", "credential": cred}})
	var fresh struct {
		Pinned struct {
			Approvers []struct{ Name string } `json:"approvers"`
		} `json:"pinned"`
		Offer *struct {
			Approvers []struct{ Name string } `json:"approvers"`
			Digest    string                  `json:"digest"`
		} `json:"offer"`
		Changes []string `json:"changes"`
	}
	if err := json.Unmarshal([]byte(h.cmd("", "approvers", "show")), &fresh); err != nil || fresh.Offer == nil ||
		len(fresh.Offer.Approvers) != 2 || len(fresh.Pinned.Approvers) != 1 || len(fresh.Changes) != 1 ||
		!strings.HasPrefix(fresh.Changes[0], "+ ") || !strings.Contains(fresh.Changes[0], "phone") {
		t.Fatalf("approvers show after a new passkey: %+v: %v", fresh, err)
	}
	if _, errOut, err := w.run("kelso-broker approvers pin", h.env(), "", bins.broker, "approvers", "pin"); err == nil ||
		!strings.Contains(errOut, "--expect "+fresh.Offer.Digest) {
		t.Fatalf("pin without --expect: %v %s", err, errOut)
	}
	if out := h.cmd("", "approvers", "pin", "--expect", fresh.Offer.Digest); !strings.Contains(out, "Pinned owner passkeys") ||
		!strings.Contains(out, "phone") {
		t.Fatalf("pin --expect: %s", out)
	}
}

var (
	reConfirmLink = regexp.MustCompile(`/confirm-connection/(cch_[a-z0-9]+)`)
	reCheckCode   = regexp.MustCompile(`Check code: ([A-Z2-7]{3}-[A-Z2-7]{3})`)
	reStatementID = regexp.MustCompile(`(?m)^\s+id\s+(con_[a-z0-9]{26})$`)
)

// confirmConnection runs a kelso command that asks for an owner's confirmation (28): the CLI prints the statement it
// decoded, the check code and the /confirm-connection link; the owner's browser opens the link and, as the page does,
// decodes the statement from its own bytes, recomputes the challenge and the check code, compares that with the
// terminal's, and deposits the passkey assertion. It returns the id of the connection the statement names.
func (c *cliUser) confirmConnection(b *browser, args ...string) string {
	w := c.w
	w.t.Helper()
	p := w.start("kelso "+strings.Join(args[:2], " "), c.env(), nil, bins.cli, append(args, "--no-browser")...)
	id := w.waitOutput(p, reConfirmLink, 60*time.Second)
	out := p.Out.String()
	code := reCheckCode.FindStringSubmatch(out)
	conn := reStatementID.FindStringSubmatch(out)
	if code == nil || conn == nil || !strings.Contains(out, "https://"+fakes.HostJiraServer+"/rest/api/2/") {
		w.t.Fatalf("the CLI didn't print the statement and its check code:\n%s", out)
	}
	params := map[string]string{"challenge_id": id}
	var h struct {
		Statement   string          `json:"statement"`
		PublicKey   json.RawMessage `json:"public_key"`
		RequestedBy map[string]any  `json:"requested_by"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/auth/connection-confirmations/{challenge_id}", params: params}).decode(w.t, &h)
	st, err := base64.RawURLEncoding.DecodeString(h.Statement)
	if err != nil {
		w.t.Fatal(err)
	}
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		w.t.Fatal(err)
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || rec.ID != conn[1] || h.RequestedBy["via"] != "cli" {
		w.t.Fatalf("the hand-off shows %+v (requested by %v), not the CLI's %s: %v", rec, h.RequestedBy, conn[1], err)
	}
	ch := brokerlocal.ConfirmationChallenge(st)
	var opts struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(h.PublicKey, &opts) != nil || opts.Challenge != base64.RawURLEncoding.EncodeToString(ch) {
		w.t.Fatal("the hand-off's options aren't over the statement's challenge")
	}
	if got := brokerlocal.ConfirmationCheckCode(ch); got != code[1] {
		w.t.Fatalf("the page's check code %s isn't the terminal's %s", got, code[1])
	}
	a := b.assertFor(h.PublicKey)
	b.must(http.StatusNoContent, request{method: "POST", route: "/v1/auth/connection-confirmations/{challenge_id}", params: params,
		body: map[string]any{"credential": a.JSON()}})
	select {
	case <-p.Done:
	case <-time.After(60 * time.Second):
		w.t.Fatalf("kelso %s didn't finish:\n%s", strings.Join(args, " "), p.Out.String())
	}
	if p.Err != nil {
		w.t.Fatalf("kelso %s: %v\n%s", strings.Join(args, " "), p.Err, p.Out.String())
	}
	// Deposited once: the page's link now leads nowhere.
	if r := b.call(request{method: "GET", route: "/v1/auth/connection-confirmations/{challenge_id}", params: params}); r.status != http.StatusNotFound {
		w.t.Fatalf("the hand-off after the deposit: %d %s", r.status, r.body)
	}
	return conn[1]
}
