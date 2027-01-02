package managed_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const gwIssuer = "https://gw.example"

// use is a world whose registry has a clock and a log of the test's.
type use struct {
	world
	clock *fakes.Clock
	log   *bytes.Buffer
	idn   *store.Identity
}

func newUse(t *testing.T) use {
	w := newWorld(t)
	idn, err := store.OpenIdentity(t.Context(), w.db.IdentityDSN, w.db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	u := use{world: w, clock: fakes.NewClock(time.Now().Truncate(time.Second)), log: &bytes.Buffer{}, idn: idn}
	if u.reg, err = managed.New(managed.Config{Identity: idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Connectors: []string{"github", "slack", "telegram", "mattermost", "gitlab", "mail", "microsoft"},
		Clock: u.clock, Log: slog.New(slog.NewTextHandler(u.log, nil))}); err != nil {
		t.Fatal(err)
	}
	return u
}

// client signs a client assertion; edit changes its claims.
func (u use) client(k *tokenstest.Key, kid string, app core.AppID, jti string, edit func(map[string]any)) string {
	now := u.clock.Now().Unix()
	c := map[string]any{"iss": string(app), "sub": string(app), "aud": gwIssuer, "iat": now, "exp": now + 60, "jti": jti}
	if edit != nil {
		edit(c)
	}
	return k.Sign(map[string]any{"typ": "JWT", "kid": kid}, c)
}

func (u use) keyed(set managed.Set, kid string) (*tokenstest.Key, managed.App) {
	u.Helper()
	k := tokenstest.NewES256()
	j := k.JWK()
	j["kid"] = kid
	return k, u.add(map[managed.Set]tokens.ClientKeys{set: parse(u.T, j)})
}

// An app is known by a working key of the set that the request needs, and every refusal looks alike.
func TestVerifyClient(t *testing.T) {
	u := newUse(t)
	k, app := u.keyed(managed.SetManage, "m1")
	verify := func(set managed.Set, assertion string) (managed.Signed, error) {
		return u.reg.VerifyClient(t.Context(), set, gwIssuer, tokens.ClientAssertionType, assertion)
	}
	good := u.client(k, "m1", app.ID, "jti-good", nil)
	if s, err := verify(managed.SetManage, good); err != nil || s.App != app.ID || s.Kid != "m1" || s.Kind != managed.KindClient {
		t.Fatalf("%+v %v", s, err)
	}
	_, other := u.keyed(managed.SetManage, "m1")
	for name, try := range map[string]func() (managed.Signed, error){
		"the other set": func() (managed.Signed, error) { return verify(managed.SetAct, good) },
		"no kid":        func() (managed.Signed, error) { return verify(managed.SetManage, u.client(k, "", app.ID, "a", nil)) },
		"unknown kid":   func() (managed.Signed, error) { return verify(managed.SetManage, u.client(k, "m2", app.ID, "a", nil)) },
		"another key": func() (managed.Signed, error) {
			return verify(managed.SetManage, u.client(tokenstest.NewES256(), "m1", app.ID, "a", nil))
		},
		"another app's kid": func() (managed.Signed, error) {
			return verify(managed.SetManage, u.client(k, "m1", other.ID, "a", nil))
		},
		"no such app": func() (managed.Signed, error) {
			return verify(managed.SetManage, u.client(k, "m1", core.AppID(ids.New(ids.PrefixApp)), "a", nil))
		},
		"another audience": func() (managed.Signed, error) {
			return verify(managed.SetManage, u.client(k, "m1", app.ID, "a", func(c map[string]any) { c["aud"] = gwIssuer + "/oauth/token" }))
		},
		"expired": func() (managed.Signed, error) {
			return verify(managed.SetManage, u.client(k, "m1", app.ID, "a", func(c map[string]any) { c["iat"], c["exp"] = 1, 60 }))
		},
		"another kind of signature": func() (managed.Signed, error) {
			return verify(managed.SetManage, k.Sign(map[string]any{"typ": "kelso-user-assertion-v1+jwt", "kid": "m1"}, map[string]any{}))
		},
	} {
		_, err := try()
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.InvalidClient || ke.Detail != "" {
			t.Errorf("%s: %v, want invalid_client without a cause", name, err)
		}
	}
	if _, err := u.reg.RetireKey(t.Context(), app.ID, "m1"); err != nil {
		t.Fatal(err)
	}
	_, err := verify(managed.SetManage, u.client(k, "m1", app.ID, "b", nil))
	want(t, err, problem.InvalidClient)
}

// A signature is accepted once for the whole app, all of a request or none, and kinds and apps don't touch each other.
func TestSpend(t *testing.T) {
	u := newUse(t)
	k, app := u.keyed(managed.SetAct, "a1")
	k2, app2 := u.keyed(managed.SetAct, "a1")
	signed := func(k *tokenstest.Key, app core.AppID, jti string, kind managed.Kind) managed.Signed {
		t.Helper()
		s, err := u.reg.VerifyClient(t.Context(), managed.SetAct, gwIssuer, tokens.ClientAssertionType, u.client(k, "a1", app, jti, nil))
		if err != nil {
			t.Fatal(err)
		}
		s.Kind = kind
		return s
	}
	one, same := signed(k, app.ID, "one", managed.KindClient), signed(k, app.ID, "one", managed.KindAssertion)
	if err := u.reg.Spend(t.Context(), one, same); err != nil {
		t.Fatalf("a jti in two kinds: %v", err)
	}
	if err := u.reg.Spend(t.Context(), signed(k2, app2.ID, "one", managed.KindClient)); err != nil {
		t.Fatalf("another app's: %v", err)
	}
	want(t, u.reg.Spend(t.Context(), one), problem.InvalidClient)
	two := signed(k, app.ID, "two", managed.KindClient)
	want(t, u.reg.Spend(t.Context(), two, same), problem.AssertionInvalid)
	if err := u.reg.Spend(t.Context(), two); err != nil {
		t.Fatalf("a refused request used up its other signature: %v", err)
	}
	// At once, exactly one gets through.
	three := signed(k, app.ID, "three", managed.KindClient)
	if got := together(8, func(int) error { return u.reg.Spend(t.Context(), three) }); got != 1 {
		t.Fatalf("%d of 8 at once were accepted", got)
	}
	// What can't be accepted any more is forgotten with the next one.
	u.clock.Advance(3 * time.Minute)
	if err := u.reg.Spend(t.Context(), signed(k, app.ID, "four", managed.KindClient)); err != nil {
		t.Fatal(err)
	}
	if n := u.rows("managing_app_jtis", app.ID); n != 1 {
		t.Fatalf("%d used signatures are kept, want the last one", n)
	}
}

func (u use) rows(table string, app core.AppID) int {
	return u.fix.Count(`SELECT count(*) FROM `+u.fix.Ident(table)+` WHERE app_id = $1`, string(app))
}

// together runs do n times at once and returns how many succeeded.
func together(n int, do func(int) error) (ok int) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			err := do(i)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			}
		})
	}
	wg.Wait()
	return ok
}

// The user limit counts those with a token within the last hour: whoever is counted always gets the next one, a new one over
// the limit is told when to come back, and the operator hears of it once an hour.
func TestHourlyLimits(t *testing.T) {
	u := newUse(t)
	_, app := u.keyed(managed.SetAct, "a1")
	if _, err := u.reg.SetCeiling(t.Context(), app.ID, func(c *managed.Ceiling) { c.UsersPerHour, c.DestructionsPerHour = 2, 1 }); err != nil {
		t.Fatal(err)
	}
	w1, w2 := core.WorkspaceID(ids.New(ids.PrefixWorkspace)), core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	const ann, bob = core.PrincipalID("usr_ann"), core.PrincipalID("usr_bob")
	user := func(wsp core.WorkspaceID, p core.PrincipalID) error {
		return u.reg.CountUser(t.Context(), app.ID, wsp, p)
	}
	free := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	over := func(what string, err error, limit managed.Limit, again time.Duration) {
		t.Helper()
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.AppLimitReached || ke.Detail != string(limit) || ke.RetryAfter != again {
			t.Fatalf("%s: %v (again in %v), want over %s, again in %v", what, err, ke.RetryAfter, limit, again)
		}
	}
	free("the first", user(w1, ann))
	u.clock.Advance(20 * time.Minute)
	free("the same person's id in another workspace is another user", user(w2, ann))
	over("a third", user(w1, bob), managed.LimitUsers, 40*time.Minute)
	free("one who is counted", user(w1, ann)) // holds the place for an hour from now
	over("a third, later", user(w1, bob), managed.LimitUsers, time.Hour)
	u.clock.Advance(50 * time.Minute)
	free("who is counted, 50 minutes later", user(w1, ann))
	u.clock.Advance(10 * time.Minute)
	free("a new one once a place is free", user(w1, bob))
	over("the one whose place ended", user(w2, ann), managed.LimitUsers, 50*time.Minute)

	free("a destruction", u.reg.CountDestruction(t.Context(), app.ID, w1))
	free("another in the same workspace", u.reg.CountDestruction(t.Context(), app.ID, w1))
	over("in another", u.reg.CountDestruction(t.Context(), app.ID, w2), managed.LimitDestructions, time.Hour)

	// 20 minutes and 80 minutes in for users, 80 for destructions.
	if n := strings.Count(u.log.String(), "level=ERROR"); n != 3 {
		t.Errorf("%d alerts in the log, want 3:\n%s", n, u.log)
	}
	if n := u.fix.Count(`SELECT count(*) FROM ` + u.fix.Ident("audit_outbox") + ` WHERE entry->>'event' = 'managing_app.limit_reached'`); n != 3 {
		t.Errorf("%d entries in the log of the home workspace, want 3", n)
	}
	if strings.Contains(u.log.String(), "usr_") {
		t.Error("the alert names a user")
	}

	if _, err := u.reg.SetCeiling(t.Context(), app.ID, func(c *managed.Ceiling) { c.UsersPerHour = managed.Unlimited }); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		free("without a limit", user(w1, core.PrincipalID(fmt.Sprint("usr_", i))))
	}
	want(t, u.reg.CountUser(t.Context(), core.AppID(ids.New(ids.PrefixApp)), w1, ann), problem.CheckUnavailable)
	u.idn.Close()
	want(t, user(w1, ann), problem.CheckUnavailable)
}

// Requests at once share the places: no more get through than there are, and one user's take one.
func TestHourlyLimitTogether(t *testing.T) {
	u := newUse(t)
	_, app := u.keyed(managed.SetAct, "a1")
	if _, err := u.reg.SetCeiling(t.Context(), app.ID, func(c *managed.Ceiling) { c.UsersPerHour = 3 }); err != nil {
		t.Fatal(err)
	}
	wsp := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	count := func(p string) error { return u.reg.CountUser(t.Context(), app.ID, wsp, core.PrincipalID(p)) }
	if got := together(8, func(int) error { return count("usr_same") }); got != 8 {
		t.Fatalf("%d of 8 requests for one user got through", got)
	}
	if got := together(8, func(i int) error { return count(fmt.Sprint("usr_", i)) }); got != 2 {
		t.Fatalf("%d of 8 users got the 2 places left", got)
	}
	if n := u.rows("managing_app_counts", app.ID); n != 3 {
		t.Fatalf("%d places are taken, want 3", n)
	}
}

// A request that is held up between the check of its signature and its use can't use the signature a second time: once the
// record of the first use may be gone, it is refused, also if nobody used it.
func TestSpendTooLate(t *testing.T) {
	for wait, once := range map[time.Duration]problem.Code{
		0: "", 30 * time.Second: "", 119 * time.Second: "", 120 * time.Second: problem.InvalidClient,
		121 * time.Second: problem.InvalidClient, 10 * time.Minute: problem.InvalidClient,
	} {
		t.Run(wait.String(), func(t *testing.T) {
			u := newUse(t)
			k, app := u.keyed(managed.SetAct, "a1")
			verify := func(jti string) managed.Signed {
				t.Helper()
				s, err := u.reg.VerifyClient(t.Context(), managed.SetAct, gwIssuer, tokens.ClientAssertionType, u.client(k, "a1", app.ID, jti, nil))
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			first, unused := verify("first"), verify("unused")
			if err := u.reg.Spend(t.Context(), first); err != nil {
				t.Fatal(err)
			}
			u.clock.Advance(wait) // both signatures are valid for 60 s
			want(t, u.reg.Spend(t.Context(), first), problem.InvalidClient)
			if err := u.reg.Spend(t.Context(), unused); (err != nil || once != "") && kelso.CodeOf(err) != once {
				t.Errorf("one that wasn't used: %v, want %q", err, once)
			}
		})
	}
}

// Requests of nobody known, and those of one app, don't wait in the line of people's sign-ins.
func TestUseWaitsInLinesOfItsOwn(t *testing.T) {
	u := newUse(t)
	k, app := u.keyed(managed.SetAct, "a1")
	idn, err := store.OpenIdentity(t.Context(), u.db.IdentityDSN, u.db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	reg, err := managed.New(managed.Config{Identity: idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Clock: u.clock, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	client := func() (managed.Signed, error) {
		return reg.VerifyClient(t.Context(), managed.SetAct, gwIssuer, tokens.ClientAssertionType, u.client(k, "a1", app.ID, "one", nil))
	}
	signed, err := client()
	if err != nil {
		t.Fatal(err)
	}
	held, release := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := idn.WithIdentity(t.Context(), func(*identitydb.Queries) error { close(held); <-release; return nil }); err != nil {
			t.Error(err)
		}
	})
	<-held
	for _, c := range []struct {
		line string
		do   func() error
	}{
		{"managing app client", func() error { _, err := client(); return err }},
		{string(app.ID), func() error { return reg.Spend(t.Context(), signed) }},
		{string(app.ID), func() error { return reg.CountUser(t.Context(), app.ID, "wsp_one", "usr_one") }},
	} {
		before := idn.Waiting()[c.line]
		wg.Go(func() {
			if err := c.do(); err != nil {
				t.Errorf("%s: %v", c.line, err)
			}
		})
		for end := time.Now().Add(10 * time.Second); idn.Waiting()[c.line] == before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("nobody waits in the line %q: %v", c.line, idn.Waiting())
			}
		}
	}
	free()
	wg.Wait()
}

// An app that is stopped or whose key is retired gets no token and no entry for one, and its client authentication is used
// up all the same.
func TestIssueForAManagingApp(t *testing.T) {
	u := newUse(t)
	k, app := u.keyed(managed.SetManage, "m1")
	issue := func(jti string, before func()) (string, error) {
		t.Helper()
		c, err := u.reg.VerifyManaging(t.Context(), gwIssuer, tokens.ClientAssertionType, u.client(k, "m1", app.ID, jti, nil))
		if err != nil {
			t.Fatal(err)
		}
		if before != nil {
			before()
		}
		return c.Issue(t.Context(), "jkt")
	}
	entries := func() int {
		return u.fix.Count(`SELECT count(*) FROM `+u.fix.Ident("audit_outbox")+` WHERE entry::text LIKE '%' || $1 || '%'`, managed.EventTokenIssued)
	}
	if h, err := issue("one", nil); err != nil || h == "" || entries() != 1 {
		t.Fatalf("%q %v, %d entries", h, err, entries())
	}
	_, err := issue("one", nil)
	want(t, err, problem.InvalidClient)
	_, err = issue("two", func() {
		if _, err := u.reg.Stop(t.Context(), app.ID); err != nil {
			t.Fatal(err)
		}
	})
	want(t, err, problem.AppStopped)
	want(t, u.reg.MayManage(t.Context(), app.ID, "m1", u.clock.Now()), problem.AppStopped)
	if _, err := u.reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	_, err = issue("two", nil)
	want(t, err, problem.InvalidClient)
	_, err = issue("three", func() {
		if _, err := u.reg.RetireKey(t.Context(), app.ID, "m1"); err != nil {
			t.Fatal(err)
		}
	})
	want(t, err, problem.Unauthenticated)
	want(t, u.reg.MayManage(t.Context(), app.ID, "m1", u.clock.Now()), problem.Unauthenticated)
	if entries() != 1 {
		t.Errorf("%d entries", entries())
	}
}

// A mismatched pair spends neither signature; a successful pair spends both in the app-wide durable record.
func TestActingPairUsesOneKeyAndSeparateReplayRecords(t *testing.T) {
	u := newUse(t)
	first, second := tokenstest.NewES256(), tokenstest.NewEd25519()
	a, b := first.JWK(), second.JWK()
	a["kid"], b["kid"] = "a1", "a2"
	app := u.add(map[managed.Set]tokens.ClientKeys{managed.SetAct: parse(t, a, b)})
	raw := func(key *tokenstest.Key, kid string) string {
		now := u.clock.Now().Unix()
		return key.Sign(map[string]any{"typ": tokens.UserAssertionType, "kid": kid}, map[string]any{"iss": string(app.ID), "sub": "u1", "aud": gwIssuer, "wsp": ids.New(ids.PrefixWorkspace), "scope": "ops:read", "iat": now, "exp": now + 60, "jti": "same-jti-across-signature-kinds"})
	}
	auth1 := u.client(first, "a1", app.ID, "same-jti-across-signature-kinds", nil)
	client, err := u.reg.VerifyActing(t.Context(), gwIssuer, tokens.ClientAssertionType, auth1)
	if err != nil {
		t.Fatal(err)
	}
	assertion := raw(second, "a2")
	if _, _, err := client.Assertion(t.Context(), assertion); kelso.CodeOf(err) != problem.KeysDiffer {
		t.Fatalf("different keys: %v", err)
	}
	own := raw(first, "a1")
	_, spend, err := client.Assertion(t.Context(), own)
	if err != nil {
		t.Fatal(err)
	}
	if err := spend(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := spend(t.Context()); kelso.CodeOf(err) != problem.InvalidClient {
		t.Fatalf("used pair: %v", err)
	}
	fresh, err := u.reg.VerifyActing(t.Context(), gwIssuer, tokens.ClientAssertionType, u.client(first, "a1", app.ID, "fresh-auth", nil))
	if err != nil {
		t.Fatal(err)
	}
	_, used, err := fresh.Assertion(t.Context(), own)
	if err != nil {
		t.Fatal(err)
	}
	if err := used(t.Context()); kelso.CodeOf(err) != problem.AssertionInvalid {
		t.Fatalf("assertion used with fresh authentication: %v", err)
	}
}
