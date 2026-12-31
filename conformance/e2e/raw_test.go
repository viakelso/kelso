package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestRawRequestsFlow runs raw requests end to end on the real gateway and broker against the fake GitHub: an agent
// with the raw scopes sends REST and GraphQL requests the gateway classifies (31 Classify). A read an op route covers
// runs; a request nothing classifies is refused by the unknown-requests setting before anything is sent; under a raw
// read ceiling a pinned GraphQL query runs, and so does an unpinned query once the owner lets agents read what kelso
// doesn't know (the broker checks the document holds queries only); with the
// raw tier widened at the broker, a write an op route covers is held, approved and runs once.
func TestRawRequestsFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, enrol, a broker, GitHub with writes on approval and a raw read ceiling")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	gh := w.createAtGateway(b, "github", "github", "approve-writes")
	w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken)
	applyRaw := func(tier string) {
		t.Helper()
		c := readWriteCeiling()
		c.Raw = tier
		cj, _ := json.Marshal(c)
		h.cmd(string(cj), "ceiling", "apply", "--connection", gh.ID)
		w.waitConnection(b, gh.ID, "the raw tier "+tier, func(c connection) bool {
			return c.StoredCeiling != nil && c.StoredCeiling.Raw == tier
		})
	}
	applyRaw("read")
	cli := w.newCLI("raw-cli")
	cli.login(b, "--scope", "ops:read ops:write catalog:read approvals:wait http:raw graphql:raw")
	ag, _ := cli.newAgent("raw-agent", "--connections", "github", "--ttl", "1h", "--resource", "api",
		"--scope", "ops:write approvals:wait http:raw graphql:raw")
	raw := func(tier string, body any) resp {
		t.Helper()
		return callWith(w, ag.c, "POST", "/v1/connections/"+url.PathEscape("github")+"/"+tier, body, nil)
	}

	step("a read an op route covers runs")
	issuePath := "/repos/" + fakes.GitHubOrg + "/" + fakes.GitHubRepo + "/issues"
	r := raw("http", map[string]any{"method": "GET", "path": issuePath})
	var res struct {
		Status string `json:"status"`
		Data   struct {
			Status int `json:"status"`
			Body   any `json:"body"`
		} `json:"data"`
	}
	r.decode(t, &res)
	if r.status != http.StatusOK || res.Status != "ok" || res.Data.Status != http.StatusOK {
		t.Fatalf("raw read: %d %s", r.status, r.body)
	}

	step("a request nothing classifies is refused before it is sent")
	before := w.countRequests(fakes.HostGitHubAPI, "GET", "/user/emails")
	r = raw("http", map[string]any{"method": "GET", "path": "/user/emails"})
	if r.status != http.StatusForbidden || !strings.Contains(string(r.body), "permissions.services."+gh.ID+".unknown") {
		t.Fatalf("unknown request: %d %s", r.status, r.body)
	}
	if w.countRequests(fakes.HostGitHubAPI, "GET", "/user/emails") != before {
		t.Fatal("the refused request reached GitHub")
	}

	step("a pinned GraphQL query runs under the raw read ceiling; an unpinned one too once unknown reads are allowed")
	r = raw("graphql", map[string]any{"query": "query Viewer { viewer { login } }"})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), `"login"`) {
		t.Fatalf("pinned query: %d %s", r.status, r.body)
	}
	r = raw("graphql", map[string]any{"query": "query { viewer { login } }"})
	if r.status != http.StatusForbidden || !strings.Contains(string(r.body), "permissions.services."+gh.ID+".unknown") {
		t.Fatalf("unpinned query, unknown requests denied: %d %s", r.status, r.body)
	}
	// The owner lets agents read what kelso doesn't know (a loosening: a passkey step-up). The gateway now allows
	// the unpinned query as a read, and the broker, which reads its document as queries only, runs it under the
	// raw read ceiling.
	pr := b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/permissions"})
	var view struct {
		Settings map[string]any `json:"settings"`
	}
	pr.decode(t, &view)
	// On the connection: made with a shortcut, it has a value of its own, which the workspace's doesn't change.
	view.Settings["services"].(map[string]any)[gh.ID].(map[string]any)["unknown"] = "reads"
	b.must(http.StatusOK, request{method: "PUT", route: "/v1/admin/permissions", body: view.Settings, stepUp: true,
		ifMatch: pr.header.Get("ETag")})
	gqlBefore := w.countRequests(fakes.HostGitHubAPI, "POST", "/graphql")
	r = raw("graphql", map[string]any{"query": "query { viewer { login } }"})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), `"login"`) {
		t.Fatalf("unpinned query under a read ceiling: %d %s", r.status, r.body)
	}
	if w.countRequests(fakes.HostGitHubAPI, "POST", "/graphql") != gqlBefore+1 {
		t.Fatal("the unpinned query didn't reach GitHub once")
	}

	step("the raw tier widened at the broker: a write an op route covers is held, approved and runs once")
	applyRaw("allow")
	writes := w.countRequests(fakes.HostGitHubAPI, "POST", issuePath)
	r = raw("http", map[string]any{"method": "POST", "path": issuePath, "body": map[string]any{"title": "Raw write"}})
	if r.status != http.StatusAccepted {
		t.Fatalf("raw write: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	if w.countRequests(fakes.HostGitHubAPI, "POST", issuePath) != writes {
		t.Fatal("the held write reached GitHub before the approval")
	}
	b.approve(held.Approval.ID, "http.raw")
	done := ag.wait(held.Approval.ID)
	if st := status(done); st != "executed" {
		t.Fatalf("approved raw write: %v", done)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuePath); n != writes+1 {
		t.Fatalf("the approved write reached GitHub %d times, want once", n-writes)
	}
}

// TestNewConnectionsMayChangeThings: on a host that allowed it at the join, a connection added in the admin page can
// write, take a raw request and use the service's own tools, with nothing more to do on the host. The permission
// settings still hold the write for an approval. A read-only connection asks for none of it.
func TestNewConnectionsMayChangeThings(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a", "--allow-changes")
	gh := w.createAtGateway(b, "github", "github", "approve-writes")
	if c := gh.StoredCeiling; c.Access != "read_write" || c.Raw != "allow" || c.MCP != "allow" {
		t.Fatalf("the new connection's ceiling: %+v", c)
	}
	if c := w.createAtGateway(b, "slack", "slack", "read-only").StoredCeiling; c.Access != "read" || c.Raw != "deny" || c.MCP != "deny" {
		t.Fatalf("the read-only connection's ceiling: %+v", c)
	}
	w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken)
	cli := w.newCLI("cli")
	cli.login(b, "--scope", "ops:read ops:write catalog:read approvals:wait http:raw")
	ag, _ := cli.newAgent("agent", "--connections", "github", "--ttl", "1h", "--resource", "api",
		"--scope", "ops:write approvals:wait http:raw")
	issues := "/repos/" + fakes.GitHubOrg + "/" + fakes.GitHubRepo + "/issues"
	writes := w.countRequests(fakes.HostGitHubAPI, "POST", issues)
	r := callWith(w, ag.c, "POST", "/v1/connections/github/http",
		map[string]any{"method": "POST", "path": issues, "body": map[string]any{"title": "Raw write"}}, nil)
	if r.status != http.StatusAccepted || w.countRequests(fakes.HostGitHubAPI, "POST", issues) != writes {
		t.Fatalf("raw write: %d %s, want it held", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	b.approve(held.Approval.ID, "http.raw")
	if st := status(ag.wait(held.Approval.ID)); st != "executed" || w.countRequests(fakes.HostGitHubAPI, "POST", issues) != writes+1 {
		t.Fatalf("the approved raw write: %s", st)
	}
}

// TestRawTiersSlackGoogle runs the raw tiers of an RPC-style API and of a service on two hosts on the real gateway
// and broker against the fakes: Slack's read methods run over POST as the manifest's read patterns, a GET of a
// write method is an unknown write and never sent; Google's raw paths name their API, and a Gmail read and a
// Calendar read reach their own hosts under a raw read ceiling, while a path outside the prefixes (Gmail settings)
// is refused before anything is sent.
func TestRawTiersSlackGoogle(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, enrol, a broker, Slack and Gmail with raw read ceilings")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	slack := w.createAtGateway(b, "slack", "slack", "read-only")
	w.sealCredential(b, slack.ID, h.sas, fakes.SlackBotToken)
	gmail := w.createAtGateway(b, "google", "gmail", "read-only")
	h.cmd(fakes.GoogleClient.Secret, "credential", "set", "--connection", gmail.ID, "--slot", "app", "--kind", "app",
		"--client-id", fakes.GoogleClient.ID)
	var begun struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/oauth",
		params: map[string]string{"connection": gmail.ID}, stepUp: true, body: map[string]any{}}).decode(t, &begun)
	w.followOAuth(b, begun.AuthorizeURL)
	for _, id := range []string{slack.ID, gmail.ID} {
		c := readWriteCeiling()
		c.Raw = "read"
		cj, _ := json.Marshal(c)
		h.cmd(string(cj), "ceiling", "apply", "--connection", id)
		w.waitConnection(b, id, "the raw tier read", func(c connection) bool {
			return c.StoredCeiling != nil && c.StoredCeiling.Raw == "read"
		})
	}
	cli := w.newCLI("raw-cli")
	cli.login(b, "--scope", "ops:read ops:write catalog:read approvals:wait http:raw graphql:raw")
	ag, _ := cli.newAgent("raw-agent", "--connections", "slack,gmail", "--ttl", "1h", "--resource", "api",
		"--scope", "ops:write approvals:wait http:raw")
	raw := func(con string, body any) resp {
		t.Helper()
		return callWith(w, ag.c, "POST", "/v1/connections/"+url.PathEscape(con)+"/http", body, nil)
	}
	ok := func(what string, r resp) {
		t.Helper()
		var res struct {
			Status string `json:"status"`
			Data   struct {
				Status int `json:"status"`
			} `json:"data"`
		}
		r.decode(t, &res)
		if r.status != http.StatusOK || res.Status != "ok" || res.Data.Status != http.StatusOK {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
	}

	step("Slack: a read method over POST is a read pattern and runs under the raw read ceiling")
	before := w.countRequests(fakes.HostSlack, "POST", "/api/auth.test")
	ok("POST auth.test", raw("slack", map[string]any{"method": "POST", "path": "/auth.test"}))
	if w.countRequests(fakes.HostSlack, "POST", "/api/auth.test") != before+1 {
		t.Fatal("POST auth.test didn't reach Slack once")
	}

	step("Slack: a GET of a write method is an unknown write, refused before it is sent")
	posts := w.countRequests(fakes.HostSlack, "GET", "/api/chat.postMessage")
	r := raw("slack", map[string]any{"method": "GET", "path": "/chat.postMessage",
		"query": map[string]any{"channel": []string{"C1"}, "text": []string{"hi"}}})
	if r.status != http.StatusForbidden || !strings.Contains(string(r.body), "permissions.services."+slack.ID+".unknown") {
		t.Fatalf("GET chat.postMessage: %d %s", r.status, r.body)
	}
	if w.countRequests(fakes.HostSlack, "GET", "/api/chat.postMessage") != posts {
		t.Fatal("the refused request reached Slack")
	}

	step("Google: a Gmail read and a Calendar read reach their own hosts")
	labels := w.countRequests(fakes.HostGmail, "GET", "/gmail/v1/users/me/labels")
	ok("Gmail labels", raw("gmail", map[string]any{"method": "GET", "path": "/gmail/v1/users/me/labels"}))
	if w.countRequests(fakes.HostGmail, "GET", "/gmail/v1/users/me/labels") != labels+1 {
		t.Fatal("the Gmail read didn't reach gmail.googleapis.com once")
	}
	cals := w.countRequests(fakes.HostCalendar, "GET", "/calendar/v3/users/me/calendarList")
	ok("calendar list", raw("gmail", map[string]any{"method": "GET", "path": "/calendar/v3/users/me/calendarList"}))
	if w.countRequests(fakes.HostCalendar, "GET", "/calendar/v3/users/me/calendarList") != cals+1 {
		t.Fatal("the Calendar read didn't reach www.googleapis.com once")
	}

	step("Google: Gmail's settings are outside the raw prefixes")
	r = raw("gmail", map[string]any{"method": "GET", "path": "/gmail/v1/users/me/settings/forwardingAddresses"})
	if r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "raw prefixes") {
		t.Fatalf("Gmail settings: %d %s", r.status, r.body)
	}
	if w.countRequests(fakes.HostGmail, "GET", "/gmail/v1/users/me/settings/forwardingAddresses") != 0 {
		t.Fatal("the refused request reached Gmail")
	}

	// Raw reads of an OTP mail (google 1.7.0 raw.encoded and raw.content): the parts, the raw message and the
	// attachments come base64url-encoded, and the gateway decodes and screens them under the mailbox lock.
	signIn, _ := fakes.GmailFixture(fakes.GmailSignInCode)
	fwd, _ := fakes.GmailFixture(fakes.GmailForwardedCode)
	body := func(what string, r resp) map[string]any {
		t.Helper()
		var res struct {
			Status string `json:"status"`
			Data   struct {
				Status int            `json:"status"`
				Body   map[string]any `json:"body"`
			} `json:"data"`
		}
		r.body = undelimit(r.body)
		r.decode(t, &res)
		if r.status != http.StatusOK || res.Status != "ok" || res.Data.Status != http.StatusOK || res.Data.Body == nil {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
		return res.Data.Body
	}
	get := func(path string, query map[string][]string) resp {
		in := map[string]any{"method": "GET", "path": path}
		if query != nil {
			in["query"] = query
		}
		return raw("gmail", in)
	}
	noCode := func(what string, r resp, codes ...string) {
		t.Helper()
		for _, c := range codes {
			if all := decodedAll(t, r.body); strings.Contains(all, c) {
				t.Fatalf("%s: %q passed: %s", what, c, r.body)
			}
		}
	}

	step("Gmail raw: a sign-in mail in format full and raw is dropped whole; its code passes in no form")
	for _, format := range []string{"full", "raw"} {
		r := get("/gmail/v1/users/me/messages/"+signIn.ID, map[string][]string{"format": {format}})
		b := body("sign-in mail "+format, r)
		noCode("sign-in mail "+format, r, "482913", "expires in 10 minutes")
		if b["id"] != signIn.ID || b["threadId"] != signIn.ThreadID() {
			t.Fatalf("%s: ids not kept: %v", format, b)
		}
	}

	step("Gmail raw: a thread holding the sign-in mail")
	r = get("/gmail/v1/users/me/threads/"+signIn.ThreadID(), nil)
	body("thread", r)
	noCode("thread", r, "482913", "expires in 10 minutes")

	step("Gmail raw: a colleague's mail keeps its text, the code removed inside the encoded part")
	r = get("/gmail/v1/users/me/messages/"+fwd.ID, map[string][]string{"format": {"full"}})
	body("forwarded code", r)
	noCode("forwarded code", r, "551204")
	if !strings.Contains(decodedAll(t, r.body), "can you check the dashboard") {
		t.Fatalf("forwarded code: the text was removed: %s", r.body)
	}

	step("Gmail raw: a part that isn't UTF-8 (Latin-1) goes through the files rules' binary check, and its code passes in no form")
	latin := fakes.GmailMessage{ID: "m91rawlatin1", From: "Banque <noreply@banque.example.fr>", To: fakes.GmailAddress,
		Subject: "Votre code", Date: "Thu, 15 Jan 2026 09:30:00 +0000", Labels: []string{"INBOX"},
		Body: "Votre code de v\xe9rification est 662914. Ne le partagez pas."}
	w.fakes.Gmail.PutMessage(latin)
	r = get("/gmail/v1/users/me/messages/"+latin.ID, map[string][]string{"format": {"full"}})
	body("Latin-1 part", r)
	noCode("Latin-1 part", r, "662914")
	if !strings.Contains(string(r.body), "withheld_fields") {
		t.Fatalf("Latin-1 part not withheld by the files rules: %s", r.body)
	}

	step("Gmail raw: an attachment is a download op's file route, which the broker refuses to a raw request")
	att := fakes.GmailMessage{ID: "m90rawattach", From: "Example Accounts <no-reply@accounts.example.com>",
		To: fakes.GmailAddress, Subject: "Your files", Date: "Thu, 15 Jan 2026 09:30:00 +0000", Labels: []string{"INBOX"},
		Body: "One file attached.", Attachments: []fakes.GmailAttachment{
			{PartID: "1", Filename: "codes.txt", MimeType: "text/plain", Data: []byte("Your verification code is 731946. Do not share it.")}}}
	w.fakes.Gmail.PutMessage(att)
	mb := body("attachment message", get("/gmail/v1/users/me/messages/"+att.ID, nil))
	var aid string
	for _, p := range mb["payload"].(map[string]any)["parts"].([]any) {
		if id, ok := p.(map[string]any)["body"].(map[string]any)["attachmentId"].(string); ok {
			aid = id
		}
	}
	if aid == "" {
		t.Fatalf("no attachment id: %v", mb)
	}
	path := "/gmail/v1/users/me/messages/" + att.ID + "/attachments/" + aid
	r = get(path, nil)
	if r.status != http.StatusBadGateway || !strings.Contains(string(r.body), "xfer_mismatch") {
		t.Fatalf("raw attachment: %d %s", r.status, r.body)
	}
	noCode("raw attachment", r, "731946")
	if n := w.countRequests(fakes.HostGmail, "GET", path); n != 0 {
		t.Fatalf("the refused attachment read reached Gmail %d times", n)
	}
}

// decodedAll is a raw call's response with every base64url string in it decoded too, and a decoded MIME message's
// parts decoded (base64 and quoted-printable), as an agent could decode them.
func decodedAll(t *testing.T, b []byte) string {
	t.Helper()
	b = undelimit(b)
	var root any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	out := []string{string(b)}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		case string:
			d, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimRight(x, "="))
			if err != nil {
				return
			}
			out = append(out, string(d))
			if msg, err := mail.ReadMessage(strings.NewReader(string(d))); err == nil {
				out = append(out, mimeText(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body)...)
			}
		}
	}
	walk(root)
	return strings.Join(out, "\n")
}

// delimiters are the untrusted delimiters the gateway puts around free text a tainted read returns (model hygiene,
// gateway/internal/taint): an agent decoding a value strips them first.
var delimiters = regexp.MustCompile(`⟦/?untrusted:[^⟧]*⟧`)

func undelimit(b []byte) []byte { return delimiters.ReplaceAll(b, nil) }

// mimeText returns every leaf part of a MIME body decoded from its transfer encoding, leniently: what doesn't
// decode is returned as it is.
func mimeText(ctype, cte string, r io.Reader) []string {
	mt, params, _ := mime.ParseMediaType(ctype)
	if strings.HasPrefix(mt, "multipart/") {
		var out []string
		mr := multipart.NewReader(r, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return out
			}
			out = append(out, mimeText(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p)...)
		}
	}
	raw, _ := io.ReadAll(r)
	switch strings.ToLower(cte) {
	case "base64":
		clean := strings.Map(func(c rune) rune {
			if strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", c) {
				return c
			}
			return -1
		}, string(raw))
		d, _ := base64.RawStdEncoding.DecodeString(clean[:len(clean)/4*4])
		return []string{string(raw), string(d)}
	case "quoted-printable":
		d, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
		return []string{string(raw), string(d)}
	}
	return []string{string(raw)}
}
