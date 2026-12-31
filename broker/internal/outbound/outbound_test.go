package outbound_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

func TestCallInjectsTheCredentialAndFiltersHeaders(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	c, err := w.token(con, fakes.GitHubToken)
	if err != nil {
		t.Fatal(err)
	}
	if c.Account.ID != strconv.Itoa(fakes.GitHubUserID) || c.Account.Label != fakes.GitHubLogin {
		t.Fatalf("probe = %+v", c.Account)
	}
	r := w.get(con)
	expect(t, r, brokerv1.ExecResult_OK, "")
	if r.Frame.GetHttp().GetStatus() != http.StatusOK || !bytes.Contains(r.Body, []byte(`"number":1`)) {
		t.Fatalf("response %d %s", r.Frame.GetHttp().GetStatus(), r.Body)
	}
	reqs := w.env.Requests(fakes.HostGitHubAPI)
	last := reqs[len(reqs)-1]
	if last.Header.Get("Authorization") != "Bearer "+fakes.GitHubToken {
		t.Fatal("credential not injected as the manifest's bearer header")
	}
	if last.Header.Get("User-Agent") != "kelso-broker/test" || last.Header.Get("X-Not-Allowed") != "" {
		t.Fatalf("headers sent: %v", last.Header)
	}
	for _, h := range r.Frame.GetHttp().GetHeaders() {
		if strings.EqualFold(h.GetName(), "Set-Cookie") {
			t.Fatalf("header %s passed", h.GetName())
		}
	}
	if rc := w.receipt(r); rc.Out != "ok" || rc.St != 200 || rc.Acct != strconv.Itoa(fakes.GitHubUserID) {
		t.Fatalf("receipt %+v", rc)
	}
}

// Step 10: a URL outside the slot's fence or an address the SSRF guard blocks never reaches the network.
func TestStep10RefusesBeforeSending(t *testing.T) {
	t.Run("ssrf", func(t *testing.T) {
		for _, addr := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.7", "::ffff:169.254.169.254"} {
			resolve := netguard.StaticResolver{fakes.HostGitHubAPI: {netip.MustParseAddr(addr)}}
			w := newWorld(t, func(c *outbound.Config) {
				c.Dialer = dialer(nil, resolve)
				c.Dialer.AllowPrivate = nil
			})
			con := w.connection("github", false)
			// The probe can't run either: store without it through the store directly is not possible, so the
			// refusal of the probe is the first observation.
			if _, err := w.token(con, fakes.GitHubToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
				t.Fatalf("%s: probe err = %v", addr, err)
			}
			if n := len(w.env.Requests("")); n != 0 {
				t.Fatalf("%s: %d requests reached the fakes", addr, n)
			}
		}
	})
	t.Run("ssrf on a call", func(t *testing.T) {
		w := newWorld(t)
		con := w.connection("github", false)
		if _, err := w.token(con, fakes.GitHubToken); err != nil {
			t.Fatal(err)
		}
		before := len(w.env.Requests(""))
		blocked := netguard.StaticResolver{fakes.HostGitHubAPI: {netip.MustParseAddr("169.254.169.254")}}
		bad, err := outbound.New(outbound.Config{Dialer: dialer(w.env, blocked), RootCAs: w.env.CA.Pool}, w.st)
		if err != nil {
			t.Fatal(err)
		}
		bad.SetPermits(anybody{})
		rec, _, _ := w.state.Record(con)
		m, _ := w.state.Manifests().Get("github", 1)
		_, err = bad.Do(w.ctx, callFor(rec, m, issueGet()))
		if code(err) != grant.RefusalSSRFBlocked || sent(err) {
			t.Fatalf("err = %v", err)
		}
		if len(w.env.Requests("")) != before {
			t.Fatal("a blocked call reached the network")
		}
	})
	t.Run("fence", func(t *testing.T) {
		w := newWorld(t)
		con := w.connection("github", false)
		if _, err := w.token(con, fakes.GitHubToken); err != nil {
			t.Fatal(err)
		}
		before := len(w.env.Requests(""))
		rec, _, _ := w.state.Record(con)
		m, _ := w.state.Manifests().Get("github", 1)
		for _, u := range []string{"https://api.github.com.evil.example/repos/x", "https://slack.com/api/auth.test",
			"https://user@api.github.com/user", "https://api.github.com/../user", "http://api.github.com/user",
			"https://auth.fakes.test/token"} {
			r := issueGet()
			r.url = u
			_, err := w.out.Do(w.ctx, callFor(rec, m, r))
			if code(err) != grant.RefusalFenceViolation || sent(err) {
				t.Fatalf("%s: err = %v", u, err)
			}
		}
		if len(w.env.Requests("")) != before {
			t.Fatal("a fenced-off call reached the network")
		}
	})
}

// The acceptance test: a service that echoes the credential in every encoding gets every echo replaced, and the
// receipt counts the replacements.
func TestLeakScanReplacesAnEchoedCanaryInEveryEncoding(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	tok := fakes.GitHubToken
	echo := strings.Join([]string{tok, base64.StdEncoding.EncodeToString([]byte(tok)),
		base64.RawURLEncoding.EncodeToString([]byte(tok)), hex.EncodeToString([]byte(tok)),
		strings.ToUpper(hex.EncodeToString([]byte(tok))), url.QueryEscape("x " + tok),
		base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer " + tok))}, "|")
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: http.StatusOK, Body: `{"echo":"` + echo + `"}`})
	r := w.get(con)
	expect(t, r, brokerv1.ExecResult_OK, "")
	canary.AssertAbsent(t, "response body", r.Body)
	if rc := w.receipt(r); rc.Scrub < 7 {
		t.Fatalf("scrub = %d", rc.Scrub)
	}
}

// A write whose connection drops after it was sent has an unknown outcome; a read is a plain failure; a write that
// never connected failed.
func TestDropMidWriteIsUnknownOutcome(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Drop: true})
	r := w.comment(con)
	expect(t, r, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
	if rc := w.receipt(r); rc.Out != "unknown" {
		t.Fatalf("receipt out = %s", rc.Out)
	}
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Drop: true})
	expect(t, w.get(con), brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
}

func TestResponseLimitsAndRedirects(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	big := strings.Repeat("x", 2048)
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 200, Body: big})
	c := callFor(rec, m, issueGet())
	c.MaxResponseBytes = 1024
	resp, err := w.out.Do(w.ctx, c)
	if err != nil || !resp.Truncated || len(resp.Body) != 1024 {
		t.Fatalf("truncation: %v %v", err, resp)
	}
	resp, err = w.out.Do(w.ctx, callFor(rec, m, issueGet()))
	if err != nil || resp.Status != 200 {
		t.Fatalf("plain call: %v", err)
	}
	// The test manifest names no response headers: only the baseline passes.
	if resp.Header.Get("X-Oauth-Scopes") != "" || resp.Header.Get("Content-Type") == "" {
		t.Fatalf("allowed headers dropped: %v", resp.Header)
	}
}

// A credential the identity probe refuses is not stored, and the old one stays (06 Identity probe).
func TestProbeFailureLeavesTheOldCredential(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{fakes.ExpiredToken, canary.GitHubPAT("unknown")} {
		if _, err := w.token(con, bad); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
			t.Fatalf("err = %v", err)
		}
	}
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: http.StatusOK, Body: `{"login":"x"}`}) // no /id
	if _, err := w.token(con, fakes.GitHubOtherToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Fatalf("shape: err = %v", err)
	}
	// Another account is refused by the pin, not by the probe.
	if _, err := w.token(con, fakes.GitHubOtherToken); state.Code(err) != brokerlocal.CodeAccountMismatch {
		t.Fatalf("other account: err = %v", err)
	}
	cred, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil || string(cred.SecretUnsent()) != fakes.GitHubToken || cred.Version != 1 {
		t.Fatalf("stored credential changed: v%d", cred.Version)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

func TestProbesOfEachConnector(t *testing.T) {
	w := newWorld(t)
	slack := w.connection("slack", false)
	c, err := w.token(slack, fakes.SlackBotToken)
	if err != nil || c.Account.ID != fakes.SlackTeamID+":"+fakes.SlackBotUserID {
		t.Fatalf("slack bot: %+v %v", c.Account, err)
	}
	// The kind and the context (06 Identity probe): auth.test's bot_id makes a bot; the label is the user,
	// the context the workspace.
	if c.Account.Kind != manifest.ActorBot || c.Account.Label != "kelso-bot" || c.Account.Context != fakes.SlackTeamName {
		t.Fatalf("slack bot account: %+v", c.Account)
	}
	slackUser := w.connection("slack", false)
	if c, err := w.token(slackUser, fakes.SlackUserToken); err != nil || c.Account.ID != fakes.SlackTeamID+":"+fakes.SlackUserID ||
		c.Account.Kind != manifest.ActorPerson || c.Account.Label != "tester" || c.Account.Context != fakes.SlackTeamName {
		t.Fatalf("slack user: %+v %v", c.Account, err)
	}
	// Slack answers HTTP 200 with ok:false for a bad token: the predicate refuses it.
	slack2 := w.connection("slack", false)
	if _, err := w.token(slack2, canary.SlackBot("unknown")); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Fatalf("slack bad token: %v", err)
	}
	gmail := w.connection("google", false)
	if c, err := w.token(gmail, fakes.GmailToken); err != nil || c.Account.ID != strings.ToLower(fakes.GmailAddress) {
		t.Fatalf("gmail: %+v %v", c.Account, err)
	}
	// A send-only credential can't read the profile: the alternative probe (OIDC userinfo) names the account.
	send := w.connection("google", true)
	c, err = w.token(send, fakes.GmailSendToken, fakes.ScopeGmailSend, fakes.ScopeOpenID, fakes.ScopeEmail)
	if err != nil || c.Account.ID != strings.ToLower(fakes.GmailAddress) {
		t.Fatalf("gmail send-only: %+v %v", c.Account, err)
	}
	if n := len(w.env.Requests(fakes.HostUserinfo)); n != 1 {
		t.Fatalf("userinfo probes = %d", n)
	}
	// Linear's probe is a POST of the manifest's viewer query (a probe body, sent as JSON); the fake refuses a GET.
	linear := w.connection("linear", false)
	if c, err := w.token(linear, fakes.LinearAPIKey); err != nil || c.Account.ID != fakes.LinearOrgID+":"+fakes.LinearAlice {
		t.Fatalf("linear: %+v %v", c.Account, err)
	}
}

// A label that echoes the credential is dropped; an account id that does is a failed probe.
func TestProbeDoesNotLeakTheSecret(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 200,
		Body: `{"id":583231,"login":"` + base64.StdEncoding.EncodeToString([]byte(fakes.GitHubToken)) + `"}`})
	c, err := w.token(con, fakes.GitHubToken)
	if err != nil || c.Account.Label != "" || c.Account.ID != "583231" {
		t.Fatalf("%+v %v", c.Account, err)
	}
	con2 := w.connection("github", true)
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 200, Body: `{"id":"` + fakes.GitHubOtherToken + `"}`})
	if _, err := w.token(con2, fakes.GitHubOtherToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Fatalf("err = %v", err)
	}
}

func TestConcurrentCallsAreRaceFree(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if r := w.get(con); r.Frame.GetStatus() != brokerv1.ExecResult_OK {
				t.Errorf("status %s %s", r.Frame.GetStatus(), r.Frame.GetRefusal())
			}
		})
	}
	wg.Wait()
}
