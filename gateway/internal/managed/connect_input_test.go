package managed_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/hpke"
)

// sealedPool is connectPool's part for typed secrets. Like the broker it opens what the browser sealed, keeps a number per try in
// memory, counts the tries that reached the service and repeats the answer to a repeated one.
type sealedPool struct {
	key      *ecdh.PrivateKey
	fixed    map[string]string
	servers  map[string]string // what the broker says of a server; one that isn't here is admitted
	verdicts map[string]string // what the service says of a secret; one that isn't here is right
	opened   []string          // the secrets that reached the service
	scopes   []string
	part     string // of a mailbox, which a verdict is about
	tries    map[string]*sealedTry
}

type sealedTry struct {
	try         string
	config      map[string]string
	number      []byte
	until       time.Time
	left        uint32
	asked       int
	answers     map[string]managed.StagingResult
	destination []string
}

func (p *connectPool) SealKeys(context.Context, core.WorkspaceID, core.BrokerID) (managed.SealKeys, error) {
	return managed.SealKeys{Identity: []byte("identity"), Sealing: p.key.PublicKey().Bytes(), Signature: []byte("signature")}, nil
}

// restart forgets the numbers, as a broker's memory does.
func (p *connectPool) restart() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.tries {
		s.number = nil
	}
}

func (p *connectPool) sealed(f *stagedConnect, wsp core.WorkspaceID, a managed.StagingAction) managed.StagingResult {
	in, id := a.Input, a.Binding.Session
	refused := func(code string) managed.StagingResult {
		return managed.StagingResult{Session: id, Status: managed.StagingRefused, Code: code}
	}
	out := managed.StagingResult{Session: id, Generation: f.generation, Status: f.phase, Deadline: f.deadline, Connection: a.Binding.Connection, Account: f.account}
	s := p.tries[id]
	if s == nil {
		s = &sealedTry{left: 5, answers: map[string]managed.StagingResult{}}
		p.tries[id] = s
		f.deadline = p.clock.Now().Add(30 * time.Minute)
		out.Deadline = f.deadline
	}
	if f.phase != "begun" {
		if f.phase == "failed" {
			out.Code = "tries_exhausted"
		}
		return out
	}
	if answer, ok := s.answers[in.Try]; ok {
		return answer
	}
	for _, key := range []string{"host", "imap_host", "smtp_host"} {
		if code := p.servers[in.Config[key]]; code != "" {
			return refused(code)
		}
	}
	result := func() *managed.StagingInputResult { return &managed.StagingInputResult{Try: in.Try, TriesLeft: s.left} }
	if a.Op == "staging.begin" {
		s.asked++
		if s.try != in.Try || len(s.number) == 0 || !p.clock.Now().Before(s.until) {
			s.number, s.until = []byte(ids.New(ids.PrefixCall))[5:5+hpke.NumberSize], p.clock.Now().Add(10*time.Minute)
		}
		host := in.Config["host"]
		if host == "" {
			host = "api.service.test"
		}
		s.try, s.config, s.destination = in.Try, in.Config, []string{"fence default https://" + host + "/api/"}
		if a.Binding.Connector == "mail" {
			s.destination = []string{"fence default imap://" + in.Config["imap_host"] + ":" + in.Config["imap_port"]}
			if to := in.Config["smtp_host"]; to != "" {
				s.destination = append(s.destination, "fence default submission://"+to+":"+in.Config["smtp_port"])
			}
		}
		out.Input = result()
		out.Input.Number, out.Input.NumberDeadline, out.Input.Destination = s.number, s.until, s.destination
		out.Input.Unverified = a.Binding.Connector == "gitlab" || a.Binding.Connector == "mail"
		return out
	}
	if s.try != in.Try || !maps.Equal(s.config, in.Config) || len(s.number) == 0 || !bytes.Equal(s.number, in.Number) || !p.clock.Now().Before(s.until) {
		return refused("entry_ended")
	}
	plain, err := hpke.OpenEntry(p.key, in.Number, string(wsp), string(a.Binding.Broker), string(a.Binding.Connection), "default", s.destination, in.Sealed)
	if err != nil {
		return refused("seal_mismatch")
	}
	if a.Binding.Connector != "mail" && bytes.ContainsAny(plain, " \n") {
		return refused("input_invalid")
	}
	p.opened = append(p.opened, string(plain))
	s.number = nil
	if code := p.verdicts[string(plain)]; code != "" {
		if s.left--; s.left == 0 {
			f.phase, out.Status, out.Code = "failed", "failed", "tries_exhausted"
			return out
		}
		out.Status, out.Code, out.FailureClass, out.Input = managed.StagingRetry, code, "rejected", result()
		out.Part = p.part
		s.answers[in.Try] = out
		return out
	}
	f.phase, f.deadline = "staged", p.clock.Now().Add(5*time.Minute)
	f.account = &managed.StagingAccount{ID: "account-1", Host: in.Config["host"], Label: "deploy-bot", Scopes: p.scopes}
	if login := in.Config["login"]; login != "" {
		f.account.Label = login
	}
	out.Status, out.Deadline, out.Account = "staged", f.deadline, f.account
	return out
}

const tokenServices = "telegram mattermost gitlab"

// offersTokens lets the app's customers connect the services whose token they paste.
func (w *connectWorld) offersTokens() {
	w.Helper()
	all := append(strings.Fields(tokenServices), "github", "mail")
	if _, err := w.reg.SetCeiling(w.Context(), w.by.App, func(c *managed.Ceiling) { c.Connectors = all }); err != nil {
		w.Fatal(err)
	}
	if err := w.reg.SetConnectSettings(w.Context(), w.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{"https://product.test/connected"}, Connectors: all}); err != nil {
		w.Fatal(err)
	}
	for _, c := range strings.Fields(tokenServices) {
		w.pool.offers = append(w.pool.offers, managed.SignInOffer{Connector: c, Major: 1, Authorization: managed.SealedWay(c), Method: managed.MethodSealed})
	}
	w.pool.offers = append(w.pool.offers, managed.SignInOffer{Connector: "mail", Major: 1, Authorization: "password", Method: managed.MethodSealed, MailProviders: mailHints(w.T)})
}

// typing is one started session with the browser that types into its form.
type typing struct {
	*connectWorld
	s      managed.ConnectSession
	cookie string
}

func (w *connectWorld) typing(connector string, again ...core.ConnectionID) *typing {
	w.Helper()
	y := &typing{w, w.choose(connector, managed.SealedWay(connector), again...), browserCookie()}
	if err := w.engine.Start(w.Context(), w.workspace.ID, y.s.ID, y.s.URL[strings.LastIndex(y.s.URL, "/")+1:], y.cookie); err != nil {
		w.Fatal(err)
	}
	y.settle()
	return y
}

func (y *typing) settle() {
	y.Helper()
	y.engine.Settle(y.Context(), y.workspace.ID, y.s.ID, 5*time.Second)
}

func (y *typing) page() managed.ConnectPage {
	y.Helper()
	p, err := y.engine.View(y.Context(), y.workspace.ID, y.s.ID, y.cookie)
	if err != nil {
		y.Fatal(err)
	}
	return p
}

func (y *typing) form() managed.ConnectForm {
	y.Helper()
	p := y.page()
	if p.Form == nil {
		y.Fatalf("no form: %s %s", p.State, p.Reason)
	}
	return *p.Form
}

func (y *typing) server(host string) managed.ConnectForm {
	y.Helper()
	if err := y.engine.Server(y.Context(), y.workspace.ID, y.s.ID, y.cookie, map[string]string{"host": host}); err != nil {
		y.Fatal(err)
	}
	y.settle()
	return y.form()
}

// seal is what the browser makes of a secret for the form's try.
func (y *typing) seal(secret string) (try string, sealed []byte) {
	y.Helper()
	try = y.form().Try
	to, ok, err := y.engine.Target(y.Context(), y.workspace.ID, y.s.ID, y.cookie, try)
	if err != nil || !ok {
		y.Fatalf("no target: %v %v", ok, err)
	}
	sealed, err = hpke.SealEntry(to.Keys.Sealing, to.Number, string(to.Workspace), string(to.Broker), string(to.Connection), to.Slot, to.Destination, []byte(secret))
	if err != nil {
		y.Fatal(err)
	}
	return try, sealed
}

func (y *typing) send(try string, sealed []byte) bool {
	y.Helper()
	taken, err := y.engine.Submit(y.Context(), y.workspace.ID, y.s.ID, y.cookie, try, sealed)
	if err != nil {
		y.Fatal(err)
	}
	return taken
}

func (y *typing) paste(secret string) managed.ConnectPage {
	y.Helper()
	if !y.send(y.seal(secret)) {
		y.Fatal("the form took nothing")
	}
	y.settle()
	return y.page()
}

func (y *typing) finish() managed.ConnectSession {
	y.Helper()
	p, err := y.engine.RetryReturn(y.Context(), y.workspace.ID, y.s.ID, y.cookie)
	if err != nil {
		y.Fatal(err)
	}
	_, code, _ := strings.Cut(p.ReturnURL, "code=")
	code, _, _ = strings.Cut(code, "&")
	if _, err = y.engine.Complete(y.Context(), y.by, y.workspace.ID, y.s.ID, code, "u1"); err != nil {
		y.Fatal(err)
	}
	y.settle()
	return y.get(y.s.ID)
}

// From the form to the product's connection: each service's fields, a wrong token and then the right one, and the account before
// the person goes back.
func TestConnectTypedToken(t *testing.T) {
	for _, connector := range strings.Fields(tokenServices) {
		t.Run(connector, func(t *testing.T) {
			w := newConnectWorld(t)
			w.offersTokens()
			w.pool.verdicts["wrong"] = "token_rejected"
			y := w.typing(connector)
			if connector != "telegram" {
				if f := y.form(); f.Ready || f.Fixed || w.pool.sessions[y.s.ID] != nil {
					t.Fatalf("before a server: %+v", f)
				}
				if f := y.server(" https://Chat.Example.com/team/town-square "); f.Config["host"] != "chat.example.com" || !slices.Equal(f.Servers, []string{"https://chat.example.com/api/"}) {
					t.Fatalf("the server: %+v", f)
				}
			}
			if f := y.form(); !f.Ready || f.TriesLeft != 5 || f.Code != "" || f.Account != nil {
				t.Fatalf("the form: %+v", f)
			}
			first := y.form().Try
			p := y.paste("wrong")
			if f := p.Form; p.State != "started" || p.Waiting || !f.Ready || f.Code != "token_rejected" || f.TriesLeft != 4 || f.Try == first {
				t.Fatalf("after a wrong one: %+v %+v", p, p.Form)
			}
			if p = y.paste("right"); p.State != "awaiting_completion" || p.Form.Account == nil || p.Form.Account.Label != "deploy-bot" {
				t.Fatalf("after the right one: %+v", p)
			}
			if got := w.get(y.s.ID); got.Connection != nil {
				t.Error("the product learns the account before it is the person's")
			}
			if got := y.finish(); got.State != "completed" || got.Connection.AccountID != "account-1" || got.SignIn != managed.SealedWay(connector) {
				t.Fatalf("%+v", got)
			}
			if !slices.Equal(w.pool.opened, []string{"wrong", "right"}) {
				t.Errorf("the service saw %q", w.pool.opened)
			}
			for _, a := range w.pool.calls {
				if a.Op == "staging.begin" && a.Generation != 0 || a.Op != "staging.begin" && a.Generation == 0 {
					t.Errorf("%s with the generation %d", a.Op, a.Generation)
				}
				if (a.Input != nil) != (a.Op == "staging.begin" || a.Op == "staging.stage") {
					t.Errorf("%s with the input %v", a.Op, a.Input)
				}
			}
		})
	}
}

// The person corrects the server or the secret, whichever the code is about, and is asked for nothing that can't help.
func TestConnectTypedTokenFailures(t *testing.T) {
	for _, tc := range []struct {
		connector, server, secret string // what the broker says of each
		ready                     bool
		state, reason             string
	}{
		{"mattermost", "destination_not_admitted", "", false, "started", ""},
		{"mattermost", "endpoint_unreachable", "", false, "started", ""},
		{"mattermost", "", "server_unreachable", false, "started", ""},
		{"mattermost", "", "certificate_invalid", false, "started", ""},
		{"mattermost", "", "access_denied", true, "started", ""},
		{"gitlab", "", "scopes_insufficient", true, "started", ""},
		{"gitlab", "", "submission_lost", true, "started", ""},
		{"telegram", "", "probe_failed", true, "started", ""},
		{"telegram", "", "server_unreachable", true, "started", ""}, // its server is fixed, so only trying again can help
		{"mattermost", "access_ended", "", false, "cancelled", "access_ended"},
		{"mattermost", "staging_unsupported", "", false, "failed", "kelso_error"},
		{"mattermost", "binding_mismatch", "", false, "failed", "kelso_error"},
	} {
		t.Run(tc.connector+" "+tc.server+tc.secret, func(t *testing.T) {
			w := newConnectWorld(t)
			w.offersTokens()
			w.pool.servers["chat.example.com"], w.pool.verdicts["typed"] = tc.server, tc.secret
			y := w.typing(tc.connector)
			if tc.connector != "telegram" {
				if err := w.engine.Server(t.Context(), w.workspace.ID, y.s.ID, y.cookie, map[string]string{"host": "chat.example.com"}); err != nil {
					t.Fatal(err)
				}
				y.settle()
			}
			if tc.secret != "" {
				y.paste("typed")
			}
			p := y.page()
			if p.State != tc.state || p.Reason != tc.reason || p.Waiting {
				t.Fatalf("%s %q, waiting %v", p.State, p.Reason, p.Waiting)
			}
			if tc.state != "started" {
				return
			}
			if p.Form.Code != tc.server+tc.secret || p.Form.Ready != tc.ready {
				t.Fatalf("%+v", p.Form)
			}
			// The same session still takes the right ones.
			if tc.connector != "telegram" {
				if f := y.server("other.example.com"); !f.Ready || f.Code != "" {
					t.Fatalf("another server: %+v", f)
				}
			}
			if p = y.paste("right"); p.State != "awaiting_completion" {
				t.Fatalf("%s %+v", p.State, p.Form)
			}
		})
	}
}

// What is no server's address never leaves the gateway and isn't kept: it can be the token in the wrong field.
func TestConnectServerAddress(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	y := w.typing("gitlab")
	for _, typed := range []string{"", "localhost", "http://git.example.com", "git.example.com:8443", "a b.example.com", "user@git.example.com", "glpat-abc.01.xyz", "corp-abcdefghijklmnopqrstuvwxyz0.01.0w1x2y3zz", "corp-abcdefghijklmnopqrstuvwxyz0.0w1x2y3zz", "git_lab.example.com", strings.Repeat("a.", 127) + "com"} {
		if f := y.server(typed); f.Code != "server_invalid" || f.Ready || len(f.Config) != 0 {
			t.Errorf("%q: %+v", typed, f)
		}
	}
	if len(w.pool.calls) != 0 {
		t.Errorf("%d orders", len(w.pool.calls))
	}
	if f := y.server("https://git.example.com/group/project"); !f.Ready || f.Config["host"] != "git.example.com" {
		t.Errorf("%+v", f)
	}
	// What only looks a little like a token is a name.
	for _, typed := range []string{"a-long-name-for-the-git-server-of-team-01.example.com", "gitlab-production-of-everybody.xn--p1ai", "01.git-server-number-0123456789.io", "git.v2.example.com"} {
		if f := y.server(typed); !f.Ready || f.Config["host"] != typed {
			t.Errorf("%q: %+v", typed, f)
		}
	}
	// Back to the form of the server and on with another: what was typed for the first is no good for the second.
	try, sealed := y.seal("right")
	if f := y.server("other.example.com"); f.Try == try || y.send(try, sealed) {
		t.Error("a secret for one server was taken for another")
	}
	if p := y.page(); p.State != "started" || !p.Form.Ready || len(w.pool.opened) != 0 {
		t.Errorf("%+v", p)
	}
}

// Five wrong secrets end the session, and so do many servers: it can't be used to find out which there are.
func TestConnectTypedTokenLimits(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	w.pool.verdicts["wrong"] = "token_rejected"
	y := w.typing("telegram")
	for left := uint32(4); left > 0; left-- {
		if p := y.paste("wrong"); p.State != "started" || p.Form.TriesLeft != left {
			t.Fatalf("%d left: %+v", left, p.Form)
		}
	}
	if p := y.paste("wrong"); p.State != "failed" || p.Reason != "tries_exhausted" || p.Form != nil {
		t.Fatalf("%+v", p)
	}

	y = w.typing("mattermost")
	w.pool.servers["a.example.com"] = "endpoint_unreachable"
	before := len(w.pool.calls)
	for range 100 {
		if err := w.engine.Server(t.Context(), w.workspace.ID, y.s.ID, y.cookie, map[string]string{"host": "a.example.com"}); err != nil {
			t.Fatal(err)
		}
		y.settle()
	}
	asked := 0
	for _, a := range w.pool.calls[before:] {
		if a.Op == "staging.begin" {
			asked++
		}
	}
	if p := y.page(); asked != 40 || p.State != "failed" || p.Reason != "tries_exhausted" {
		t.Errorf("%d servers, then %s %s", asked, p.State, p.Reason)
	}
	if last := w.pool.calls[len(w.pool.calls)-1]; last.Op != "staging.drop" {
		t.Errorf("the broker's session stays: %s", last.Op)
	}
}

// Two tabs, a second press, an old form, a lost answer and restarts on both sides: a secret is used once and never lost in silence.
func TestConnectTypedTokenOnce(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	w.pool.verdicts["wrong"] = "token_rejected"
	y := w.typing("telegram")
	try, sealed := y.seal("wrong")
	if !y.send(try, sealed) || y.send(try, sealed) {
		t.Fatal("the same press was taken twice, or not at all")
	}
	if p := y.page(); !p.Waiting {
		t.Error("the page doesn't wait")
	}
	if w.fix.Scalar(`SELECT transient_enc IS NULL FROM connect_sessions WHERE id = $1`, y.s.ID) != false {
		t.Error("the submission isn't stored for a restart")
	}
	w.pool.lose = "staging.stage"
	y.settle() // the answer is lost after the service was asked
	w.clock.Advance(time.Minute)
	again, err := managed.NewConnectSessions(w.cfg) // and the gateway restarts
	if err != nil {
		t.Fatal(err)
	}
	if err = again.Round(t.Context(), w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	y.settle()
	if f := y.form(); f.Code != "token_rejected" || f.TriesLeft != 4 || len(w.pool.opened) != 1 {
		t.Fatalf("%+v after %q", f, w.pool.opened)
	}
	if y.send(try, sealed) { // the other tab
		t.Error("an old form was taken")
	}

	// The broker restarts after the browser sealed: nothing reached the service, and the same try goes on.
	try, sealed = y.seal("right")
	w.pool.restart()
	if !y.send(try, sealed) {
		t.Fatal("not taken")
	}
	y.settle()
	if f := y.form(); f.Code != "entry_ended" || !f.Ready || f.Try != try || f.TriesLeft != 4 {
		t.Fatalf("after the broker's restart: %+v", f)
	}
	// Before sealing, the page asks for a fresh number, so a restart while the person types costs nothing.
	w.pool.restart()
	if err = w.engine.Renew(t.Context(), w.workspace.ID, y.s.ID, y.cookie, try); err != nil {
		t.Fatal(err)
	}
	y.settle()
	if p := y.paste("right"); p.State != "awaiting_completion" {
		t.Fatalf("%+v", p.Form)
	}
	if y.send(try, sealed) {
		t.Error("a secret was taken after the right one")
	}
	if !slices.Equal(w.pool.opened, []string{"wrong", "right"}) {
		t.Errorf("the service saw %q", w.pool.opened)
	}
}

// The pool goes away and comes back: what was sent waits, and the session's end stays where it was.
func TestConnectTypedTokenPoolAway(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	y := w.typing("telegram")
	deadline := w.fix.Scalar(`SELECT deadline::text FROM connect_sessions WHERE id = $1`, y.s.ID)
	y.send(y.seal("right"))
	w.pool.unavailable = true
	y.settle()
	if p := y.page(); p.State != "started" || !p.Waiting {
		t.Fatalf("%+v", p)
	}
	w.pool.unavailable = false
	w.clock.Advance(time.Minute)
	if got := w.fix.Scalar(`SELECT deadline::text FROM connect_sessions WHERE id = $1`, y.s.ID); got != deadline {
		t.Errorf("the deadline moved from %v to %v", deadline, got)
	}
	y.settle()
	if p := y.page(); p.State != "awaiting_completion" {
		t.Fatalf("%+v", p)
	}

	// A number that ran out is no target any more; the page has to ask for a fresh one first.
	y = w.typing("telegram")
	target := func() (bool, error) {
		_, ok, err := w.engine.Target(t.Context(), w.workspace.ID, y.s.ID, y.cookie, y.form().Try)
		return ok, err
	}
	if ok, err := target(); !ok || err != nil {
		t.Fatalf("a fresh number: %v %v", ok, err)
	}
	w.clock.Advance(10 * time.Minute)
	if ok, err := target(); ok || err != nil {
		t.Errorf("a number that ran out: %v %v", ok, err)
	}

	// Thirty minutes, whatever the person does in them.
	y = w.typing("telegram")
	w.clock.Advance(29 * time.Minute)
	if err := w.engine.Renew(t.Context(), w.workspace.ID, y.s.ID, y.cookie, y.form().Try); err != nil {
		t.Fatal(err)
	}
	y.settle()
	w.clock.Advance(61 * time.Second)
	if p := y.page(); p.State != "expired" || p.Form != nil {
		t.Errorf("%+v", p)
	}
}

// Only the browser that started the session reaches its form, and what it sealed is good in no other session.
func TestConnectTypedTokenBelongsToItsBrowser(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	y, other := w.typing("telegram"), w.typing("telegram")
	try, sealed := y.seal("right")
	for _, cookie := range []string{"", "x", browserCookie(), other.cookie} {
		_, ok, err := w.engine.Target(t.Context(), w.workspace.ID, y.s.ID, cookie, try)
		want(t, err, problem.NotFound)
		if ok {
			t.Error("a target for a stranger")
		}
		_, err = w.engine.Submit(t.Context(), w.workspace.ID, y.s.ID, cookie, try, sealed)
		want(t, err, problem.NotFound)
		want(t, w.engine.Server(t.Context(), w.workspace.ID, y.s.ID, cookie, map[string]string{"host": "a.example.com"}), problem.NotFound)
		want(t, w.engine.Renew(t.Context(), w.workspace.ID, y.s.ID, cookie, try), problem.NotFound)
	}
	if other.send(try, sealed) {
		t.Error("another session took the try")
	}
	if !other.send(other.form().Try, sealed) {
		t.Fatal("not taken")
	}
	other.settle()
	if f := other.form(); f.Code != "seal_mismatch" || len(w.pool.opened) != 0 {
		t.Errorf("another session's secret: %+v, opened %q", f, w.pool.opened)
	}
	for _, sealed := range [][]byte{nil, make([]byte, hpke.Overhead), make([]byte, 5000)} {
		if y.send(try, sealed) {
			t.Errorf("took %d bytes", len(sealed))
		}
	}
}

// Ending it any way leaves nothing of the secret, also where the broker refused every server and so gave no number.
func TestConnectTypedTokenEnds(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	w.pool.servers["a.example.com"] = "destination_not_admitted"
	clean := func(y *typing) {
		t.Helper()
		if w.fix.Scalar(`SELECT transient_enc IS NULL FROM connect_sessions WHERE id = $1`, y.s.ID) != true {
			t.Error("the form stays")
		}
		if last := w.pool.calls[len(w.pool.calls)-1]; last.Op != "staging.drop" || last.Binding.Session != y.s.ID {
			t.Errorf("the last order is %s", last.Op)
		}
	}
	y := w.typing("mattermost")
	y.server("a.example.com")
	if _, err := w.engine.Back(t.Context(), w.workspace.ID, y.s.ID, "", y.cookie); err != nil {
		t.Fatal(err)
	}
	y.settle()
	clean(y)

	y = w.typing("telegram")
	y.paste("right")
	if _, err := w.engine.Back(t.Context(), w.workspace.ID, y.s.ID, "", y.cookie); err != nil { // not this account
		t.Fatal(err)
	}
	y.settle()
	if got := w.get(y.s.ID); got.State != "cancelled" || got.Reason != "by_person" {
		t.Errorf("%+v", got)
	}
	clean(y)

	y = w.typing("mattermost")
	y.server("a.example.com")
	if err := w.st.WithWorkspace(t.Context(), w.workspace.ID, func(q *store.Queries) error {
		now := w.clock.Now()
		_, err := q.ConnectSessionsEnd(t.Context(), store.ConnectSessionsEndParams{WorkspaceID: string(w.workspace.ID), Now: &now})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	y.settle()
	clean(y)
}

// Signing in again asks for no server, and says when the service can't tell whether it is the same account.
func TestConnectTypedTokenAgain(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	w.pool.offers = append(w.pool.offers, managed.SignInOffer{Connector: "gitlab", Major: 1, Authorization: "oauth_app", App: "shared"})
	a := &accounts{list: map[core.ConnectionID]core.ManagedConnection{}}
	w.ws.UseConnections(a)
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	a.list[id] = core.ManagedConnection{ID: id, User: "u1", Connector: "gitlab", State: core.ManagedActive, SignIn: "token", SignInReported: true, AccountHost: "git.example.com"}
	if s := w.choose("gitlab", "", id); s.SignIn != "token" {
		t.Errorf("it is %q", s.SignIn)
	}
	_, err := w.tryChoose("gitlab", "oauth_app", id)
	refusal(t, "an OAuth app of another server", err, problem.InvalidInput, "sign_in: this account isn't at gitlab.com")
	w.pool.fixed = map[string]string{"host": "git.example.com"}
	y := w.typing("gitlab", id)
	f := y.form()
	if !f.Ready || !f.Fixed || !f.Unverified || f.Config["host"] != "git.example.com" {
		t.Fatalf("%+v", f)
	}
	if f = y.server("other.example.com"); f.Config["host"] != "git.example.com" {
		t.Error("the account moved to another server")
	}
	w.pool.fixed = nil
	if y = w.typing("gitlab"); y.server("git.example.com").Unverified {
		t.Error("a new account is compared with none")
	}
	at := a.list[id]
	at.AccountHost = "gitlab.com"
	a.list[id] = at
	if s := w.choose("gitlab", "oauth_app", id); s.SignIn != "oauth_app" {
		t.Errorf("from a token to the sign-in: %q", s.SignIn)
	}
}

// A product that names no way gets the connector's default or a clear refusal, never a way of another kind.
func TestConnectTypedTokenOffers(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	list, _, err := w.engine.Connectors(t.Context(), w.by, w.workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.Connector == "github" || c.Connector == "slack" || c.Connector == "microsoft" {
			continue
		}
		if len(c.Ways) != 1 || !c.Ways[0].Sealed() || c.App != "" || c.NotOffered != "" || (c.Default == "") != (c.Connector == "gitlab") {
			t.Errorf("%+v", c)
		}
	}
	if s := w.choose("telegram", ""); s.State != "created" {
		t.Errorf("%+v", s)
	}
	_, err = w.tryChoose("gitlab", "")
	refusal(t, "the default, which is a sign-in", err, problem.CeilingDenied, "gitlab oauth_app")
	for i := range w.pool.offers {
		if w.pool.offers[i].Connector == "telegram" {
			w.pool.offers[i].Reason = "destination_not_admitted"
		}
	}
	_, err = w.tryChoose("telegram", "bot_token")
	refusal(t, "one the host hasn't opened", err, problem.CeilingDenied, "telegram")
}

// The gateway never has the token in clear: not in its rows, its log of events or an error, and nobody's answer names it.
func TestConnectTypedTokenIsNowhereInClear(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	wrong, right := canary.New("wrong_token")+strings.Repeat("x", 1000), canary.New("right_token")
	w.pool.verdicts[wrong] = "token_rejected"
	y := w.typing("mattermost")
	y.server("chat.example.com")
	look := func(when string) {
		t.Helper()
		if err := w.st.WithWorkspace(t.Context(), w.workspace.ID, func(q *store.Queries) error {
			r, err := q.ConnectSessionGet(t.Context(), string(w.workspace.ID), y.s.ID)
			if err != nil {
				return err
			}
			raw, _ := json.Marshal(r)
			canary.AssertAbsent(t, when+", the row", raw)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for what, v := range map[string]any{"the page": y.page(), "the product's view": w.get(y.s.ID), "the audit log": w.audit.Entries(), "the orders": w.pool.calls} {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), wrong) || strings.Contains(string(raw), right) {
				t.Errorf("%s, %s has the token", when, what)
			}
		}
	}
	kept := func() int {
		return w.fix.Count(`SELECT length(transient_enc) FROM connect_sessions WHERE id = $1`, y.s.ID)
	}
	before := kept()
	y.send(y.seal(wrong))
	look("sent")
	if with := kept(); with < before+len(wrong) {
		t.Fatalf("%d bytes before the ciphertext and %d with it", before, with)
	}
	y.settle()
	look("refused")
	if after := kept(); after > before+len(wrong)/2 {
		t.Errorf("the gateway keeps the ciphertext after the broker's answer: %d bytes, %d before it", after, before)
	}
	y.paste(right)
	look("accepted")
	y.finish()
	look("connected")
	if !slices.Equal(w.pool.opened, []string{wrong, right}) {
		t.Errorf("%d secrets reached the service", len(w.pool.opened))
	}
}
