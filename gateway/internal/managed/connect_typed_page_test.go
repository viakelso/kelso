package managed_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/pkg/hpke"
)

var tryValue = regexp.MustCompile(`name="try" value="([A-Za-z0-9_-]{22})"`)

func (r shown) try(t *testing.T) string {
	t.Helper()
	m := tryValue.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("no try in %s", r.body)
	}
	return m[1]
}

// sealed does what the page's script does: it asks for the target and seals the token for it.
func (b *connectBrowser) sealed(c managed.ConnectSession, try, token string) string {
	b.s.Helper()
	r := b.do(http.MethodPost, page(c), url.Values{"do": {"prepare"}, "try": {try}})
	var to struct {
		SealingPub  string `json:"sealing_pub"`
		Number      string
		Workspace   string
		Broker      string
		Connection  string
		Slot        string
		Destination []string
		Suite       string
	}
	if r.code != http.StatusOK || r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &to) != nil || to.Suite != hpke.SuiteName {
		b.s.Fatalf("prepare: %d %s", r.code, r.body)
	}
	key, _ := base64.RawURLEncoding.DecodeString(to.SealingPub)
	number, _ := base64.RawURLEncoding.DecodeString(to.Number)
	out, err := hpke.SealEntry(key, number, to.Workspace, to.Broker, to.Connection, to.Slot, to.Destination, []byte(token))
	if err != nil {
		b.s.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(out)
}

func (b *connectBrowser) submit(c managed.ConnectSession, try, sealed string) shown {
	b.s.Helper()
	return b.do(http.MethodPost, page(c), url.Values{"do": {"submit"}, "try": {try}, "sealed": {sealed}})
}

// paste is the whole of the page's form, up to the page that the browser sees then.
func (b *connectBrowser) paste(c managed.ConnectSession, token string) shown {
	b.s.Helper()
	try := b.get(page(c)).try(b.s.T)
	if r := b.submit(c, try, b.sealed(c, try, token)); r.to != page(c) {
		b.s.Fatalf("submit: %d %q", r.code, r.to)
	}
	return b.get(page(c))
}

func (s *connectSite) typing(connector, way string, again ...core.ConnectionID) (managed.ConnectSession, *connectBrowser) {
	s.Helper()
	c := s.choose(connector, way, again...)
	b := s.browser()
	b.get(link(c))
	if r := b.press(link(c), "start"); r.to != page(c) {
		s.Fatalf("Start: %d to %q", r.code, r.to)
	}
	return c, b
}

// What a customer sees, from the link to the product: the server, a wrong token, the right one, whose it is, and the way back.
func TestConnectTypedPageWholeWay(t *testing.T) {
	var log bytes.Buffer
	s := newConnectSite(t, func(c *httpapi.Config) { c.Log = slog.New(slog.NewJSONHandler(&log, nil)) })
	s.offersTokens()
	s.pool.scopes = []string{"read_api"}
	wrong, right := canary.New("wrong_token"), canary.New("right_token")
	s.pool.verdicts[wrong], s.pool.servers["nowhere.example.com"] = "token_rejected", "endpoint_unreachable"
	c := s.choose("gitlab", "token")
	b := s.browser()
	way, _ := managed.ConnectWay("gitlab", "token")
	first := b.get(link(c))
	first.has(t, http.StatusOK, append([]string{"<h1>Connect your GITLAB account</h1>", "kelso connects accounts for Board:", "You'll paste a token from GITLAB on the next page.", "Board never gets it", "<noscript>", "needs JavaScript"}, way.AsksFor...)...)
	if r := b.press(link(c), "start"); r.to != page(c) {
		t.Fatalf("Start: %d %q", r.code, r.to)
	}
	b.get(page(c)).has(t, http.StatusOK, "Your GitLab server", "Don't type the token here", `name="host"`, `value="gitlab.com"`, "Back to Board")

	server := func(host string) shown {
		t.Helper()
		if r := b.do(http.MethodPost, page(c), url.Values{"do": {"server"}, "host": {host}}); r.to != page(c) {
			t.Fatalf("server: %d %q", r.code, r.to)
		}
		return b.get(page(c))
	}
	server("no address").has(t, http.StatusOK, "That isn't a server's address.", `value="gitlab.com"`)
	server("nowhere.example.com").has(t, http.StatusOK, "kelso can't find nowhere.example.com on the internet. Check how you spelled it.", `value="nowhere.example.com"`)
	form := server("git.example.com")
	form.has(t, http.StatusOK, "sends it only to git.example.com.", `id="secret" type="password"`, "<noscript>", "needs JavaScript", "https://git.example.com/-/user_settings/personal_access_tokens", `href="?server"`)
	field := regexp.MustCompile(`<input id="secret"[^>]*>`).FindString(form.body)
	if strings.Contains(field, "name=") || strings.Contains(field, "value=") || !strings.Contains(field, `autocomplete="off"`) || !strings.Contains(field, " disabled") {
		t.Errorf("the token's field: %s", field)
	}
	if got := html.UnescapeString(form.body); !strings.Contains(got, `data-servers="["https://git.example.com/api/"]"`) {
		t.Error("the script isn't told what the person read")
	}
	b.get(page(c)+"?server").has(t, http.StatusOK, `name="host"`, `value="git.example.com"`)

	b.paste(c, wrong).has(t, http.StatusOK, "GITLAB doesn't accept this token.", "You have 4 tries left.", `id="secret"`)
	done := b.paste(c, right)
	done.has(t, http.StatusOK, "Is this the right account?", "deploy-bot", "git.example.com", "Read everything that this account can, and change nothing", "Yes, back to Board", "No, don't connect it")
	if s.get(c.ID).Connection != nil {
		t.Error("the product has the account already")
	}
	code := s.back(c, b.press(page(c), "return"))
	if got, answer := s.api(s.by.App, http.MethodPost, s.sessions()+"/"+c.ID+"/complete", map[string]any{"code": code, "user": "u1"}); got != http.StatusOK || answer["state"] != "completed" || answer["sign_in"] != "token" {
		t.Errorf("complete: %d %v", got, answer)
	}
	if b.get(page(c)).has(t, http.StatusOK, "Your GITLAB account is connected"); strings.Contains(b.get(page(c)).body, "deploy-bot") {
		t.Error("the account stays on the page")
	}
	if strings.Contains(log.String(), wrong) || strings.Contains(log.String(), right) {
		t.Errorf("the log: %s", log.String())
	}
}

// Each of the broker's codes has words of its own that say what to do, and none shows a code.
func TestConnectTypedPageSaysWhatToDo(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	seen := map[string]string{}
	note := regexp.MustCompile(`(?s)<p class="note" role="alert">(.*?)</p>`)
	for _, code := range []string{"token_rejected", "access_denied", "scopes_insufficient", "probe_failed", "submission_lost", "server_unreachable", "certificate_invalid", "destination_not_admitted", "endpoint_unreachable", "server_changed"} {
		c, b := s.typing("mattermost", "")
		s.pool.servers["chat.example.com"], s.pool.verdicts["typed"] = "", code
		if code == "endpoint_unreachable" || code == "destination_not_admitted" || code == "server_changed" {
			s.pool.servers["chat.example.com"] = code
		}
		b.do(http.MethodPost, page(c), url.Values{"do": {"server"}, "host": {"chat.example.com"}})
		r := b.get(page(c))
		if s.pool.servers["chat.example.com"] == "" {
			r = b.paste(c, "typed")
		}
		m := note.FindStringSubmatch(r.body)
		if m == nil {
			t.Errorf("%s: no note in %s", code, r.body)
			continue
		}
		if other := seen[m[1]]; other != "" || strings.Contains(m[1], code) || strings.Contains(m[1], "That didn") {
			t.Errorf("%s: %q, as %s", code, m[1], other)
		}
		seen[m[1]] = code
	}
}

// A person who didn't choose the server isn't asked to check it, and learns that the token may not be whole.
func TestConnectTypedPageWithoutAServer(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	for code, want := range map[string]string{"credentials_rejected": "TELEGRAM doesn't accept this token. Check that you copied the whole token",
		"probe_failed": "TELEGRAM gave no answer that kelso understands. Check that you copied the whole token", "server_unreachable": "kelso can't reach TELEGRAM right now.",
		"certificate_invalid": "The security certificate of TELEGRAM isn't valid"} {
		c, b := s.typing("telegram", "")
		s.pool.verdicts["typed"] = code
		r := b.paste(c, "typed")
		r.has(t, http.StatusOK, want, `id="secret"`)
		for _, not := range []string{"Check the address", "is a TELEGRAM server", "administrator"} {
			if strings.Contains(html.UnescapeString(r.body), not) {
				t.Errorf("%s: %q", code, not)
			}
		}
	}
}

// An old tab, a reload, the back button and a second press never use a secret again, and say so where it matters.
func TestConnectTypedPageTwoTabs(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	s.pool.verdicts["wrong"] = "token_rejected"
	c, b := s.typing("telegram", "")
	try := b.get(page(c)).try(t)
	sealed := b.sealed(c, try, "wrong")
	b.submit(c, try, sealed)
	if r := b.submit(c, try, sealed); r.to != page(c)+"?again" {
		t.Fatalf("the second press: %d %q", r.code, r.to)
	}
	b.get(page(c)+"?again").has(t, http.StatusOK, "TELEGRAM doesn't accept this token.") // the reason is the better word
	if r := b.do(http.MethodPost, page(c), url.Values{"do": {"prepare"}, "try": {try}}); r.code != http.StatusConflict {
		t.Errorf("a target for an old try: %d %s", r.code, r.body)
	}
	if len(s.pool.opened) != 1 {
		t.Errorf("the service saw %d", len(s.pool.opened))
	}
	c, b = s.typing("mattermost", "")
	server := func(host string) {
		b.do(http.MethodPost, page(c), url.Values{"do": {"server"}, "host": {host}})
	}
	server("a.example.com")
	try = b.get(page(c)).try(t)
	sealed = b.sealed(c, try, "right")
	server("b.example.com") // in the other tab
	if r := b.submit(c, try, sealed); r.to != page(c)+"?again" {
		t.Fatalf("%d %q", r.code, r.to)
	}
	b.get(page(c)+"?again").has(t, http.StatusOK, "This page was an old one", "sends it only to b.example.com")
	b.paste(c, "right").has(t, http.StatusOK, "Is this the right account?", "Everything that this account can do in Mattermost")
	// Not this one: nothing is connected, and the product gets no code.
	if code := s.back(c, b.press(page(c), "back")); code != "" {
		t.Error("a code for a token that the person took back")
	}
	s.is(c.ID, "cancelled", "by_person")
}

// While the pool is away the page waits and goes on by itself. Its script gets no target, and what is too large or not sealed is
// taken by nobody.
func TestConnectTypedPageWaits(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	c, b := s.typing("telegram", "")
	try := b.get(page(c)).try(t)
	for _, bad := range []string{"", "%%%", "right", base64.RawURLEncoding.EncodeToString(make([]byte, 6000))} {
		if r := b.submit(c, try, bad); r.to != page(c)+"?again" {
			t.Errorf("%d characters: %d %q", len(bad), r.code, r.to)
		}
	}
	// The script keeps what was typed while the broker is away, and the same try goes on when it is back.
	s.pool.unavailable = true
	prepare := url.Values{"do": {"prepare"}, "try": {try}}
	for range 2 {
		if r := b.do(http.MethodPost, page(c), prepare); r.code != http.StatusServiceUnavailable || r.header.Get("Content-Type") != "application/json" {
			t.Errorf("while the broker is away: %d %s", r.code, r.body)
		}
	}
	if r := b.do(http.MethodPost, page(c), url.Values{"do": {"prepare"}, "try": {"another"}}); r.code != http.StatusConflict {
		t.Errorf("an old page while the broker is away: %d", r.code)
	}
	s.pool.unavailable = false
	s.clock.Advance(time.Minute)
	s.run(c.ID)
	sealed := b.sealed(c, try, "right")
	s.pool.unavailable = true
	b.submit(c, try, sealed)
	r := b.get(page(c))
	r.has(t, http.StatusOK, "One moment, please", "Back to Board")
	if r.header.Get("Refresh") == "" {
		t.Error("it doesn't look again")
	}
	s.pool.unavailable = false
	s.clock.Advance(time.Minute)
	s.run(c.ID)
	b.get(page(c)).has(t, http.StatusOK, "Is this the right account?", "Everything that this bot can do in Telegram")
}

// Nobody else gets at the form: another browser, another site or a guessed id, and each of them counts as a stranger.
func TestConnectTypedPageForItsBrowserOnly(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	c, b := s.typing("telegram", "")
	try := b.get(page(c)).try(t)
	sealed := b.sealed(c, try, "right")
	stranger := s.browser()
	_, other := s.typing("telegram", "")
	for name, who := range map[string]*connectBrowser{"without a cookie": stranger, "another session's": other} {
		for _, form := range []url.Values{{"do": {"prepare"}, "try": {try}}, {"do": {"submit"}, "try": {try}, "sealed": {sealed}}, {"do": {"server"}, "host": {"a.example.com"}}} {
			r := who.do(http.MethodPost, page(c), form)
			if (r.code != http.StatusForbidden && r.code != http.StatusNotFound) || strings.Contains(r.body, "brk_") || strings.Contains(r.body, string(s.workspace.ID)) {
				t.Errorf("%s, %s: %d %s", name, form.Get("do"), r.code, r.body)
			}
		}
	}
	for _, origin := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "", "Origin", "https://evil.test"}, {"Sec-Fetch-Site", "same-site", "Origin", gatewayOrigin}} {
		for _, form := range []url.Values{{"do": {"prepare"}, "try": {try}}, {"do": {"submit"}, "try": {try}, "sealed": {sealed}}} {
			if r := b.do(http.MethodPost, page(c), form, origin...); r.code != http.StatusForbidden || strings.Contains(r.body, "brk_") {
				t.Errorf("from %v: %d %s", origin, r.code, r.body)
			}
		}
	}
	made := ids.New(ids.PrefixConnectSession)
	if r := b.do(http.MethodPost, "/connect/"+string(s.workspace.ID)+"/"+made, url.Values{"do": {"prepare"}, "try": {try}}); r.code != http.StatusNotFound {
		t.Errorf("a made-up session: %d", r.code)
	}
	if len(s.pool.opened) != 0 {
		t.Errorf("the service saw %d", len(s.pool.opened))
	}
	// Asking for a target counts like any other guess, until this address has to wait.
	guesses := 0
	for ; guesses <= httpapi.DefaultConnectMissLimit.Burst; guesses++ {
		if r := other.do(http.MethodPost, page(c), url.Values{"do": {"prepare"}, "try": {try}}); r.code == http.StatusTooManyRequests {
			break
		}
	}
	if guesses > httpapi.DefaultConnectMissLimit.Burst {
		t.Error("guesses for a target are free")
	}
	s.clock.Advance(time.Minute)
	// An OAuth session has no such form.
	g := s.create()
	gb := s.started(g)
	if r := gb.do(http.MethodPost, page(g), url.Values{"do": {"prepare"}, "try": {try}}); r.code != http.StatusConflict {
		t.Errorf("an OAuth session: %d", r.code)
	}
}

// Over HTTP the list names the method, and whose OAuth app there is only where there is one.
func TestConnectTypedWaysOverHTTP(t *testing.T) {
	s := newConnectSite(t)
	s.offersTokens()
	_, got := s.api(s.by.App, http.MethodGet, "/connectors?workspace="+string(s.workspace.ID), nil)
	for _, v := range got["items"].([]any) {
		c := v.(map[string]any)
		name := c["connector"].(string)
		if name != "github" && name != "telegram" && name != "mattermost" && name != "gitlab" {
			continue
		}
		way := c["sign_ins"].([]any)[0].(map[string]any)
		want, as := "sealed", "person"
		if name == "github" {
			want = "oauth2"
		}
		if name == "telegram" {
			as = "bot"
		}
		if way["method"] != want || way["signs_in_as"] != as || (c["oauth_app"] != nil) != (name == "github") || c["offered"] != true {
			t.Errorf("%v", c)
		}
	}
}
