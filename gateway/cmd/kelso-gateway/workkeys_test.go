package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/inject"
)

const (
	chatA = "chat-a.0123456789~_"
	chatB = "chat-b.0123456789~_"
)

// desk is a product whose agents work for its user u1.
type desk struct {
	*product
	*team.T
	wsp, user string
	agents    map[string]core.AgentRecord
	key       *tokenstest.Key
}

func newDesk(t *testing.T, automation core.AppAutomation) *desk {
	t.Helper()
	p, wsp, user := assertingProduct(t)
	d := &desk{product: p, T: team.New(t, p.db), wsp: wsp, user: user, agents: map[string]core.AgentRecord{}, key: tokenstest.NewES256()}
	d.automation(automation)
	return d
}

func (d *desk) automation(a core.AppAutomation) {
	d.t.Helper()
	if _, err := d.reg.SetCeiling(d.t.Context(), d.app.ID, func(c *managed.Ceiling) { c.Automation = a }); err != nil {
		d.t.Fatal(err)
	}
}

// keyed is a token of a user for the work key.
func (d *desk) keyed(user, key string) assertedToken {
	d.t.Helper()
	form := d.assertionForm(d.auth("a1", nil), d.assertion(d.wsp, user, "a1", nil))
	if key != "" {
		form.Set("kelso_work", key)
	}
	a := d.form(d.dpop, "/oauth2/token", form)
	a.is(d.t, "assertion", http.StatusOK, "")
	var out assertedToken
	if err := json.Unmarshal(a.body, &out); err != nil || out.Session == "" || (out.WorkState == "") != (key == "") {
		d.t.Fatalf("assertion for a work key: %s", a.body)
	}
	return out
}

// agent derives an agent's token from a user's and returns its session.
func (d *desk) agent(parent assertedToken, taint string) core.SessionID {
	d.t.Helper()
	pr := d.assertedPrincipal(d.wsp, parent)
	agent, ok := d.agents[string(pr.ID)]
	if !ok {
		var err error
		if agent, err = d.tokens.CreateAgent(d.t.Context(), pr, "helper", d.key.JKT()); err != nil {
			d.t.Fatal(err)
		}
		d.agents[string(pr.ID)] = agent
	}
	nonce, err := d.tokens.DPoPNonce(d.t.Context(), core.WorkspaceID(d.wsp))
	if err != nil {
		d.t.Fatal(err)
	}
	endpoint := gwOrigin + "/oauth2/token"
	out, err := d.tokens.Token(d.t.Context(), d.cfg.Workspace, core.TokenRequest{GrantType: tokens.GrantTokenExchange, ClientID: string(d.app.ID), ClientAssertionType: tokens.ClientAssertionType,
		ClientAssertion: d.auth("a1", nil), SubjectToken: parent.Access, SubjectTokenType: tokens.TokenTypeAccess,
		ActorToken: d.key.ActorToken(string(agent.ID), endpoint, time.Now(), time.Minute), ActorTokenType: tokens.TokenTypeJWT, Resource: gwOrigin + "/v1", KelsoSession: "child",
		KelsoSessionTaint: taint, Scope: core.ScopeOpsRead, DPoP: d.dpop.proof(d.t, http.MethodPost, endpoint, nonce, parent.Access), Method: http.MethodPost, URL: endpoint})
	if err != nil {
		d.t.Fatal(err)
	}
	return out.Session
}

// of is a session's taint and mark.
func (d *desk) of(session core.SessionID) string {
	d.t.Helper()
	return fmt.Sprint(d.Scalar(`SELECT taint || '/' || conf_max FROM work_sessions WHERE workspace_id = $1 AND id = $2`, d.wsp, string(session)))
}

func (d *desk) want(what string, session core.SessionID, want string) {
	d.t.Helper()
	if got := d.of(session); got != want {
		d.t.Fatalf("%s: the session is %s, want %s", what, got, want)
	}
}

// reads raises a session as a read of what a stranger wrote does, while that call or later.
func (d *desk) reads(session core.SessionID, taint core.Taint) {
	d.t.Helper()
	if err := d.taint.RaiseTo(d.t.Context(), core.WorkspaceID(d.wsp), session, taint); err != nil {
		d.t.Fatal(err)
	}
}

// pass lets time pass for everything the workspace holds.
func (d *desk) pass(days int) {
	d.t.Helper()
	for _, set := range []string{
		`work_sessions SET created_at = created_at - $2::interval, last_active_at = last_active_at - $2::interval, expires_at = expires_at - $2::interval, closed_at = closed_at - $2::interval`,
		`token_families SET created_at = created_at - $2::interval, renewed_at = renewed_at - $2::interval, last_used_at = last_used_at - $2::interval, not_before = not_before - $2::interval,
			not_after = not_after - $2::interval, revoked_at = revoked_at - $2::interval`,
		`managed_work SET created_at = created_at - $2::interval, last_used_at = last_used_at - $2::interval`,
		`managed_work_users SET unknown_until = unknown_until - $2::interval`,
	} {
		d.Exec(`UPDATE `+set+` WHERE workspace_id = $1`, d.wsp, fmt.Sprintf("%d days", days))
	}
}

func (d *desk) keeper(edit func(*tokens.WorkConfig)) *tokens.WorkKeeper {
	d.t.Helper()
	c := tokens.WorkConfig{Store: d.st, Audit: d.audit, Log: slog.New(slog.NewTextHandler(d.logged, nil))}
	if edit != nil {
		edit(&c)
	}
	k, err := tokens.NewWorkKeeper(c)
	if err != nil {
		d.t.Fatal(err)
	}
	return k
}

func (d *desk) sweep(edit func(*tokens.WorkConfig)) {
	d.t.Helper()
	if err := d.keeper(edit).Sweep(d.t.Context(), core.WorkspaceID(d.wsp)); err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) keys() int {
	return d.Count(`SELECT count(*) FROM managed_work WHERE workspace_id = $1 AND octet_length(work_key) = 32`, d.wsp)
}

func (d *desk) logs(event string) int {
	return d.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2`, d.wsp, event)
}

// What agents read under one key taints no agent of another key, nor of another user with the same key; and the work is new until
// the first of its agents.
func TestWorkKeysSeparateWhatAgentsRead(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	a := d.keyed("u1", chatA)
	if again := d.keyed("u1", chatA); a.WorkState != "new" || again.WorkState != "new" || again.Session != a.Session {
		t.Fatalf("a key before its first agent: %+v, then %+v", a, again)
	}
	reader := d.agent(a, "")
	d.reads(reader, core.TaintHigh)
	again := d.keyed("u1", chatA)
	if again.WorkState != "continued" || d.agent(again, "") != reader {
		t.Fatalf("the key doesn't go on: %+v", again)
	}
	d.want("the same work", reader, "high/public")

	b, unkeyed, other := d.keyed("u1", chatB), d.keyed("u1", ""), d.keyed("u2", chatA)
	if b.WorkState != "new" || other.WorkState != "new" {
		t.Fatalf("unknown keys: %+v, %+v", b, other)
	}
	seen := map[core.SessionID]bool{a.Session: true, reader: true}
	for name, token := range map[string]assertedToken{"another key": b, "no key": unkeyed, "another user": other} {
		agent := d.agent(token, "")
		d.want(name, agent, "none/public")
		if seen[token.Session] || seen[agent] {
			t.Fatalf("%s shares a session", name)
		}
		seen[token.Session], seen[agent] = true, true
	}
	if low := d.agent(d.keyed("u1", chatA), "none"); d.of(low) != "high/public" {
		t.Fatal("a stated taint lowered what the work has read")
	}
}

// A key has 16 to 128 characters of a few kinds, and stands beside an assertion only. Every refusal says which parameter, and not
// what was in it.
func TestWorkKeyFormat(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	for name, key := range map[string]string{"short": "0123456789abcde", "long": strings.Repeat("k", 129), "a space": "0123456789 abcdef", "a letter of another kind": "0123456789äbcdef", "a line": "0123456789abcdef\n",
		"a slash": "0123456789/abcdef", "percent": "0123456789%abcdef"} {
		form := d.assertionForm(d.auth("a1", nil), d.assertion(d.wsp, "u1", "a1", nil))
		form.Set("kelso_work", key)
		a := d.form(d.dpop, "/oauth2/token", form)
		a.is(t, name, http.StatusBadRequest, "invalid_input")
		if body := string(a.body); !strings.Contains(body, `"kelso_work"`) || !strings.Contains(body, `"can_pass":false`) || strings.Contains(body, strings.TrimSpace(key)) {
			t.Errorf("%s: %s", name, body)
		}
	}
	for _, key := range []string{strings.Repeat("k", 16), strings.Repeat("k", 128)} {
		d.keyed("u1", key)
	}
	form := d.request(d.auth("m1", nil))
	form.Set("kelso_work", chatA)
	d.form(d.dpop, "/oauth2/token", form).is(t, "another grant", http.StatusBadRequest, "invalid_input")
}

// The key itself is nowhere: not in a table, an audit entry or the process's log.
func TestWorkKeyIsNotKept(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.agent(d.keyed("u1", chatA), "")
	d.reads(d.keyed("u1", chatA).Session, core.TaintBase)
	tables := strings.Fields(fmt.Sprint(d.Scalar(`SELECT string_agg(quote_ident(schemaname) || '.' || quote_ident(tablename), ' ') FROM pg_tables WHERE schemaname IN ($1, $2)`, d.db.Schema, d.db.IdentitySchema)))
	if len(tables) < 50 {
		t.Fatalf("looked at %d tables only", len(tables))
	}
	hex := fmt.Sprintf("%x", chatA)
	for _, table := range tables {
		if n := d.Count(`SELECT count(*) FROM `+table+` x WHERE strpos(x::text, $1) > 0 OR strpos(x::text, $2) > 0`, chatA, hex); n != 0 {
			t.Errorf("%s holds the key", table)
		}
	}
	if strings.Contains(d.logged.String(), chatA) {
		t.Error("the log holds the key")
	}
}

// Several first requests for a key, and several first agents, meet in one session each.
func TestWorkKeyConcurrentRequests(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.agent(d.keyed("u1", chatB), "") // the agent is registered
	var mu sync.Mutex
	own, agents := map[core.SessionID]bool{}, map[core.SessionID]bool{}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			token := d.keyed("u1", chatA)
			agent := d.agent(token, "")
			mu.Lock()
			defer mu.Unlock()
			own[token.Session], agents[agent] = true, true
		})
	}
	wg.Wait()
	if len(own) != 1 || len(agents) != 1 || d.keys() != 2 {
		t.Fatalf("%d own sessions, %d of agents, %d keys", len(own), len(agents), d.keys())
	}
}

// An agent that closes its session ends its tokens and cleans nothing. What a call that began in the closed one still reads counts
// in the next, and so on along the chain.
func TestWorkKeyOutlivesItsSession(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	first := d.agent(d.keyed("u1", chatA), "")
	d.Exec(`UPDATE work_sessions SET conf_max = 'private' WHERE workspace_id = $1 AND id = $2`, d.wsp, string(first))
	d.reads(first, core.TaintBase)
	d.Exec(`UPDATE work_sessions SET closed_at = now() WHERE workspace_id = $1 AND id = $2`, d.wsp, string(first))
	next := d.keyed("u1", chatA)
	second := d.agent(next, "")
	if second == first || next.WorkState != "continued" {
		t.Fatalf("the closed session goes on, or its key was forgotten: %+v", next)
	}
	d.want("after a close", second, "base/private")
	d.Exec(`UPDATE work_sessions SET last_active_at = now() - interval '25 hours' WHERE workspace_id = $1 AND id = $2`, d.wsp, string(second))
	third := d.agent(d.keyed("u1", chatA), "")
	d.want("after a day without a request", third, "base/private")
	d.reads(first, core.TaintHigh)
	d.want("a late read in the first session", third, "high/private")
}

// Seven days after a session has ended its row goes, with its withheld values. Its work keeps the taint and the mark.
func TestWorkKeyKeepsTaintWithoutItsSession(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	con := storetest.AddConnection(t, d.db, d.wsp, "mail", d.user)
	first := d.agent(d.keyed("u1", chatA), "")
	d.Exec(`UPDATE work_sessions SET conf_max = 'private' WHERE workspace_id = $1 AND id = $2`, d.wsp, string(first))
	d.reads(first, core.TaintHigh)
	unkeyed := d.agent(d.keyed("u1", ""), "")
	d.reads(unkeyed, core.TaintBase)
	d.Exec(`INSERT INTO withheld_items (workspace_id, id, connection_id, session_id, call_id, path, reason, value_enc, value_wdek, value_kref, expires_at)
		VALUES ($1, $2, $3, $4, 'call_1', '/a', 'secret', '\x01', '\x01', 'k', now() + interval '60 days')`, d.wsp, ids.New(ids.PrefixWithheld), con, string(first))
	d.pass(7)
	d.sweep(nil)
	d.want("ended for less than seven days", first, "high/private")
	d.pass(2)
	d.sweep(nil)
	if n := d.Count(`SELECT count(*) FROM work_sessions WHERE workspace_id = $1`, d.wsp); n != 0 {
		t.Fatalf("%d rows of ended sessions stay", n)
	}
	if n := d.Count(`SELECT count(*) FROM withheld_items WHERE workspace_id = $1`, d.wsp); n != 0 {
		t.Fatal("a withheld value outlived its session")
	}
	again := d.keyed("u1", chatA)
	if again.WorkState != "continued" {
		t.Fatalf("the key was forgotten: %+v", again)
	}
	d.want("the key", d.agent(again, ""), "high/private")
	d.want("the work without a key", d.agent(d.keyed("u1", ""), ""), "base/public")
}

// A session that a queue reads under, or that a token of less than seven days ago names, stays.
func TestWorkSessionStaysWhileItIsNeeded(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	a := d.agent(d.keyed("u1", chatA), "")
	d.pass(9)
	d.Exec(`UPDATE token_families SET not_after = now() - interval '6 days' WHERE workspace_id = $1 AND wsid = $2`, d.wsp, string(a))
	d.sweep(nil)
	d.want("a token names it", a, "none/public")
	d.pass(2)
	d.sweep(nil)
	if n := d.Count(`SELECT count(*) FROM work_sessions WHERE workspace_id = $1`, d.wsp); n != 0 {
		t.Fatalf("%d sessions stay", n)
	}
}

// Sweeps and requests at the same time lose no taint.
func TestWorkKeySweepMeetsRequests(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.reads(d.agent(d.keyed("u1", chatA), ""), core.TaintHigh)
	for range 4 {
		d.pass(9)
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { d.sweep(nil) })
			wg.Go(func() { d.keyed("u1", chatA) })
		}
		wg.Wait()
		next := d.keyed("u1", chatA)
		if next.WorkState != "continued" {
			t.Fatalf("the key was forgotten: %+v", next)
		}
		d.want("after sweeps and requests", d.agent(next, ""), "high/public")
	}
}

// A key is forgotten 90 days after its last request, which a request of its sessions is too, and not before.
func TestWorkKeyIsForgottenByAge(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.reads(d.agent(d.keyed("u1", chatA), ""), core.TaintHigh)
	unkeyed := d.agent(d.keyed("u1", ""), "")
	d.reads(unkeyed, core.TaintHigh)
	d.pass(9)
	d.sweep(nil)
	d.pass(80)
	d.sweep(nil)
	if d.keys() != 1 {
		t.Fatal("forgotten after 89 days")
	}
	d.pass(2)
	d.sweep(nil)
	if d.keys() != 0 {
		t.Fatal("remembered after 91 days")
	}
	next := d.keyed("u1", chatA)
	if next.WorkState != "new" {
		t.Fatalf("a forgotten key: %+v", next)
	}
	d.want("a forgotten key", d.agent(next, ""), "none/public")
	d.want("the work without a key", d.agent(d.keyed("u1", ""), ""), "high/public")
}

// fakeTime is a clock that is wrong by off.
type fakeTime struct{ off time.Duration }

func (c fakeTime) Now() time.Time { return time.Now().Add(c.off) }

// One clock that is a year ahead, this process's or the database's alone, forgets nothing.
func TestWorkKeySurvivesAFastClock(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	session := d.agent(d.keyed("u1", chatA), "")
	d.reads(session, core.TaintHigh)
	d.sweep(func(c *tokens.WorkConfig) { c.Clock = fakeTime{365 * 24 * time.Hour} })
	d.want("this process's clock", session, "high/public")
	d.pass(100) // as far as the database's clock says
	d.sweep(func(c *tokens.WorkConfig) { c.Clock = fakeTime{-100 * 24 * time.Hour} })
	d.want("the database's clock", session, "high/public")
	d.sweep(func(c *tokens.WorkConfig) { c.Clock = fakeTime{-95 * 24 * time.Hour} })
	if d.keys() != 1 {
		t.Fatal("the key was forgotten")
	}
	d.Exec(`UPDATE managed_work SET last_used_at = now() - interval '9 days' WHERE workspace_id = $1`, d.wsp)
	d.sweep(nil) // the session's row goes, and the key is on its own
	d.sweep(func(c *tokens.WorkConfig) { c.Clock = fakeTime{365 * 24 * time.Hour} })
	d.Exec(`UPDATE managed_work SET last_used_at = now() - interval '100 days' WHERE workspace_id = $1`, d.wsp)
	d.sweep(func(c *tokens.WorkConfig) { c.Clock = fakeTime{-95 * 24 * time.Hour} })
	if d.keys() != 1 || d.Count(`SELECT count(*) FROM work_sessions WHERE workspace_id = $1 AND id = $2`, d.wsp, string(session)) != 0 {
		t.Fatal("the key was forgotten without its session's row, or the row stayed")
	}
}

// Of the keys without taint the newest stay. Of those with taint the oldest stay, and from the first that goes every unknown key
// begins at high, until the last one that went would have been forgotten by its age.
func TestWorkKeyLimits(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	few := func(c *tokens.WorkConfig) { c.MaxClean, c.MaxTainted = 2, 2 }
	key := func(kind string, i int) string { return fmt.Sprintf("%s-0123456789abcdef-%d", kind, i) }
	for i := range 4 {
		d.agent(d.keyed("u1", key("clean", i)), "")
		d.reads(d.agent(d.keyed("u1", key("tainted", i)), ""), core.TaintBase)
	}
	d.sweep(few)
	if d.keys() != 8 {
		t.Fatal("a key was forgotten while its session lives")
	}
	d.pass(9)
	d.sweep(few)
	if d.keys() != 4 {
		t.Fatalf("%d keys stay, want 2 of each", d.keys())
	}
	if d.logs(tokens.EventWorkKeysFull) != 1 || !strings.Contains(d.logged.String(), "level=ERROR") {
		t.Fatal("nobody was told that unknown keys begin at high")
	}
	for name, want := range map[string]string{key("clean", 3): "continued none/public", key("clean", 0): "new high/public", key("tainted", 0): "continued base/public",
		key("tainted", 3): "new high/public", chatA: "new high/public"} {
		token := d.keyed("u1", name)
		if got := token.WorkState + " " + d.of(d.agent(token, "")); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	d.want("another user", d.agent(d.keyed("u2", chatA), ""), "none/public")
	d.pass(75)
	d.sweep(nil)
	if d.logs(tokens.EventWorkKeysFullEnd) != 0 {
		t.Fatal("unknown keys begin clean while a forgotten one could come back")
	}
	d.pass(20)
	d.sweep(nil)
	if d.logs(tokens.EventWorkKeysFullEnd) != 1 {
		t.Fatal("the end isn't in the log")
	}
	d.want("afterwards", d.agent(d.keyed("u1", chatB), ""), "none/public")
}

// The own tokens of an automated app share one session, whatever the key, and every agent starts at its taint. That of an
// interactive app's key stays with that key.
func TestWorkKeyOfAnAutomatedApp(t *testing.T) {
	d := newDesk(t, core.AutomationAutomated)
	a, b, unkeyed := d.keyed("u1", chatA), d.keyed("u1", chatB), d.keyed("u1", "")
	if a.Session != b.Session || a.Session != unkeyed.Session {
		t.Fatal("a key separated the own tokens of an automated app")
	}
	one, two := d.agent(a, ""), d.agent(b, "")
	if one == two {
		t.Fatal("the agents of two keys share a session")
	}
	d.reads(one, core.TaintBase)
	d.want("the other key's agent", two, "none/public")
	d.reads(a.Session, core.TaintHigh)
	d.want("an agent of a key from before", d.agent(d.keyed("u1", chatB), ""), "high/public")
	d.pass(9)
	d.sweep(nil)
	d.pass(200)
	d.sweep(nil)
	d.want("a new key months later", d.agent(d.keyed("u1", "chat-c.0123456789~_"), ""), "high/public")
	d.automation(core.AutomationInteractive)
	d.want("after the app became interactive", d.agent(d.keyed("u1", "chat-d.0123456789~_"), ""), "high/public")
}

// What an automated app's tokens have read isn't lost when the app becomes interactive, also while their session still lives.
func TestWorkKeyAfterTheAppBecameInteractive(t *testing.T) {
	d := newDesk(t, core.AutomationAutomated)
	d.reads(d.keyed("u1", chatA).Session, core.TaintHigh)
	d.automation(core.AutomationInteractive)
	d.want("a known key's agent", d.agent(d.keyed("u1", chatA), ""), "high/public")
	d.want("a new key's agent", d.agent(d.keyed("u1", chatB), ""), "high/public")
}

// A token from before the app became automated reads under its key's session. What it reads meets the agents of every key.
func TestWorkKeyTokenFromBeforeTheAppBecameAutomated(t *testing.T) {
	for _, had := range []bool{false, true} {
		d := newDesk(t, core.AutomationInteractive)
		if had {
			d.keyed("u1", "")
		}
		old := d.keyed("u1", chatA)
		screening := func() *screen.Screening {
			return &screen.Screening{Fields: []screen.FieldScreening{{Path: "$.body", Injection: &screen.Injection{Level: string(inject.LevelHigh)}}}}
		}
		read := func() {
			pr := d.assertedPrincipal(d.wsp, old)
			if _, err := d.taint.Observe(t.Context(), pr, pr.Session, screening()); err != nil {
				t.Fatal(err)
			}
		}
		read()
		d.want("an interactive app's own read", d.agent(d.keyed("u1", chatB), ""), "none/public")
		d.automation(core.AutomationAutomated)
		read()
		d.want("the shared session", d.keyed("u1", chatB).Session, "high/public")
		d.want("another key's agent", d.agent(d.keyed("u1", chatB), ""), "high/public")
	}
}

// Whoever is removed leaves no work, and comes back as somebody else.
func TestWorkKeysOfARemovedUser(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.reads(d.agent(d.keyed("u1", chatA), ""), core.TaintHigh)
	d.agent(d.keyed("u2", chatA), "")
	path := "/v1/managed-workspaces/" + d.wsp + "/users/u1"
	d.send(d.token("m1"), http.MethodDelete, path, "").is(t, "remove", http.StatusOK, "")
	d.sweep(nil)
	for _, table := range []string{"managed_work", "managed_work_users"} {
		if n := d.Count(`SELECT count(*) FROM `+table+` WHERE workspace_id = $1 AND user_id = $2`, d.wsp, d.user); n != 0 {
			t.Errorf("%s keeps %d rows of a removed user", table, n)
		}
	}
	if d.keys() != 1 {
		t.Error("another user's work went too")
	}
	d.pass(9)
	d.sweep(nil)
	if n := d.Count(`SELECT count(*) FROM work_sessions WHERE workspace_id = $1`, d.wsp); n != 0 {
		t.Errorf("%d sessions stay", n)
	}
	d.send(d.token("m1"), http.MethodPut, path, "").is(t, "new user", http.StatusCreated, "")
	if next := d.keyed("u1", chatA); next.WorkState != "new" {
		t.Errorf("a removed user's work came back: %+v", next)
	}
}

// The operator has a user's keys forgotten whose sessions ended, not those that live or that a call may still read for. Then
// unknown keys begin clean again.
func TestOperatorForgetsWorkKeys(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.reads(d.agent(d.keyed("u1", chatA), ""), core.TaintHigh)
	d.reads(d.agent(d.keyed("u1", ""), ""), core.TaintHigh)
	d.pass(3)
	lives, justEnded := d.agent(d.keyed("u1", chatB), ""), d.agent(d.keyed("u1", "chat-c.0123456789~_"), "")
	d.reads(lives, core.TaintHigh)
	d.reads(justEnded, core.TaintHigh)
	d.Exec(`UPDATE work_sessions s SET closed_at = now() - interval '24 hours' FROM managed_work w
		WHERE s.workspace_id = $1 AND w.workspace_id = $1 AND w.agents_session = $2 AND s.id IN (w.own_session, w.agents_session)`, d.wsp, string(justEnded))
	d.Exec(`UPDATE managed_work_users SET unknown_until = now() + interval '50 days' WHERE workspace_id = $1 AND user_id = $2`, d.wsp, d.user)
	out := cli(t, "admin", "managed-workspaces", "clear-work", "--workspace", d.wsp, "--user", "u1")
	if !strings.Contains(out, "Forgotten work keys of "+d.user+": 1.") || !strings.Contains(out, "a day ago: 2.") {
		t.Fatal(out)
	}
	a := d.keyed("u1", chatA)
	if a.WorkState != "new" {
		t.Fatalf("the key is remembered: %+v", a)
	}
	d.want("the forgotten key", d.agent(a, ""), "none/public")
	d.want("one whose session lives", d.agent(d.keyed("u1", chatB), ""), "high/public")
	d.want("one that has just ended", d.agent(d.keyed("u1", "chat-c.0123456789~_"), ""), "high/public")
	d.want("the work without a key", d.agent(d.keyed("u1", ""), ""), "high/public")
	if d.logs(tokens.EventWorkCleared) != 1 || d.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2`, string(d.cfg.Workspace), managed.EventWorkCleared) != 1 {
		t.Error("the order isn't in both logs")
	}
}

// The operator clears what the own tokens of an automated app share. The old tokens end, a late read still counts, and no agent's
// own taint goes.
func TestOperatorClearsTheSharedSession(t *testing.T) {
	d := newDesk(t, core.AutomationAutomated)
	shared := func(want string) {
		t.Helper()
		if out := cli(t, "admin", "managed-workspaces", "clear-work", "--workspace", d.wsp, "--user", d.user, "--shared"); !strings.Contains(out, want) {
			t.Fatal(out)
		}
	}
	shared("nothing was changed")
	old := d.keyed("u1", chatA)
	d.reads(old.Session, core.TaintHigh)
	d.agent(old, "")
	shared("begin clean again")
	pr := d.signed(old.Access, http.MethodGet, "/v1/me", "")
	nonce, err := d.tokens.DPoPNonce(t.Context(), core.WorkspaceID(d.wsp))
	if err != nil {
		t.Fatal(err)
	}
	pr.Header.Set("DPoP", d.dpop.proof(t, http.MethodGet, gwOrigin+"/v1/me", nonce, old.Access))
	d.serve(pr).is(t, "a token from before", http.StatusUnauthorized, "unauthenticated")
	next := d.keyed("u1", chatB)
	d.want("the shared session", next.Session, "none/public")
	d.want("a new key", d.agent(next, ""), "none/public")
	d.want("a key with taint of its own", d.agent(d.keyed("u1", chatA), ""), "high/public")
	d.reads(old.Session, core.TaintBase)
	d.want("a late read", d.keyed("u1", "").Session, "base/public")
}

// The gateway's own job sweeps a managed workspace, and only such a one: sessions elsewhere stay.
func TestWorkSessionsJob(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.agent(d.keyed("u1", chatA), "")
	d.pass(9)
	home := string(d.cfg.Workspace)
	d.Exec(`INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_principal_id, last_active_at, expires_at)
		VALUES ($1, $2, $3, $3, now() - interval '1 year', now() - interval '1 year')`, home, ids.New(ids.PrefixSession), string(d.ownerID))
	all := d.backgroundJobs(d.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == workJob })]
	for wsp, want := range map[string]int{d.wsp: 0, home: 1} {
		if _, err := job.Run(t.Context(), core.WorkspaceID(wsp)); err != nil {
			t.Fatal(err)
		}
		if n := d.Count(`SELECT count(*) FROM work_sessions WHERE workspace_id = $1 AND last_active_at < now() - interval '8 days'`, wsp); n != want {
			t.Errorf("%d old sessions, want %d", n, want)
		}
	}
}

// The command says what it needs.
func TestClearWorkArguments(t *testing.T) {
	for _, args := range [][]string{{"--user", "u1"}, {"--workspace", "Board", "--user", "u1"}, {"--workspace", ids.New(ids.PrefixWorkspace)}} {
		var errs bytes.Buffer
		if _, err := parseManagedWorkspaces(append([]string{"clear-work"}, args...), &errs); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

// After a restore every key is new, so its product names what its conversations have read since the backup. The backup's taint
// stays, and the time of each key begins anew.
func TestWorkKeysAfterARestore(t *testing.T) {
	d := newDesk(t, core.AutomationInteractive)
	d.reads(d.agent(d.keyed("u1", chatA), ""), core.TaintBase)
	d.pass(9)
	d.sweep(nil)
	d.pass(79)
	d.Exec(`UPDATE managed_work_users SET unknown_until = now() + interval '1 day' WHERE workspace_id = $1`, d.wsp)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", d.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	var out bytes.Buffer
	// Two minutes ago: a signature made before the restore is refused.
	if err := cmdRestored(t.Context(), nil, func() time.Time { return time.Now().Add(-2 * time.Minute) }, &out, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := d.reg.Start(t.Context(), d.app.ID); err != nil {
		t.Fatal(err)
	}
	g, err := assemble(t.Context(), serveFlags{dir: os.Getenv("KELSO_STATE_DIR"), listen: "127.0.0.1:0", unboundSessions: true, auditRetentionDays: 400}, slog.New(slog.NewTextHandler(d.logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	d.gateway = g // restored while none ran
	d.pass(5)
	d.sweep(nil)
	next := d.keyed("u1", chatA)
	if next.WorkState != "new" {
		t.Fatalf("the product isn't told: %+v", next)
	}
	d.want("the key of the backup", d.agent(next, ""), "base/public")
	d.want("an unknown key", d.agent(d.keyed("u1", chatB), ""), "high/public")
	if again := d.keyed("u1", chatA); again.WorkState != "continued" {
		t.Fatalf("after its agent: %+v", again)
	}
}
