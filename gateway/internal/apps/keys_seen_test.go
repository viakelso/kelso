package apps_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// keysSeen is an app.keys_seen entry as the log reads it.
type keysSeen struct {
	App     string    `json:"app"`
	Source  string    `json:"source"`
	JWKSURL string    `json:"jwks_url"`
	Keys    []keySeen `json:"keys"`
}

type keySeen struct {
	Kid string            `json:"kid"`
	JKT string            `json:"jkt"`
	JWK map[string]string `json:"jwk"`
}

func (e *env) keysSeen(app core.AppID) []keysSeen {
	e.t.Helper()
	var out []keysSeen
	for _, a := range e.events(core.EventAppKeysSeen) {
		if a.Kind != core.AuditAdmin {
			e.t.Fatalf("kind %s", a.Kind)
		}
		b, _ := json.Marshal(a.Fields)
		var k keysSeen
		if err := json.Unmarshal(b, &k); err != nil {
			e.t.Fatal(err)
		}
		if k.App == string(app) {
			out = append(out, k)
		}
	}
	return out
}

// wantKeys checks an app.keys_seen entry's keys: kid, thumbprint and the public JWK of each.
func wantKeys(t *testing.T, got keysSeen, keys map[string]*tokenstest.Key) {
	t.Helper()
	if len(got.Keys) != len(keys) {
		t.Fatalf("keys: %+v", got.Keys)
	}
	for _, k := range got.Keys {
		want, ok := keys[k.Kid]
		if !ok || k.JKT != want.JKT() || k.JWK["x"] != want.JWK()["x"] || k.JWK["kty"] != want.JWK()["kty"] || k.JWK["d"] != "" {
			t.Fatalf("key %s: %+v", k.Kid, k)
		}
	}
	if !slices.IsSortedFunc(got.Keys, func(a, b keySeen) int { return strings.Compare(a.Kid, b.Kid) }) {
		t.Fatalf("keys not in kid order: %+v", got.Keys)
	}
}

// The app's key set is logged (app.keys_seen: kid, thumbprint and public JWK of each key) when it is registered,
// when a change gives it other keys, and when its JWKS URL serves a set not logged before, before any decision
// signed with a new key verifies: an offline verifier anchors a decision's key to the app through it (35 Audit).
func TestAppKeysSeen(t *testing.T) {
	e := setup(t)
	k1, k2, k3 := tokenstest.NewES256(), tokenstest.NewEd25519(), tokenstest.NewES256()

	// Inline keys: logged at registration, and again only when a change gives the app other keys.
	r := signedRegistration(k1)
	r.JWKS = jwksOf(map[string]*tokenstest.Key{"k1": k1, "k2": k2})
	app, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp())
	if err != nil {
		t.Fatal(err)
	}
	c := &client{app: app}
	got := e.keysSeen(c.app.App)
	if len(got) != 1 || got[0].Source != "jwks" || got[0].JWKSURL != "" {
		t.Fatalf("registration: %+v", got)
	}
	wantKeys(t, got[0], map[string]*tokenstest.Key{"k1": k1, "k2": k2})
	name := "Board 2"
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), c.app.App, core.AppPatch{Name: &name}, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := e.keysSeen(c.app.App); len(got) != 1 {
		t.Fatalf("a change without new keys logged keys: %+v", got)
	}
	set := jwksOf(map[string]*tokenstest.Key{"k3": k3})
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), c.app.App, core.AppPatch{JWKS: set}, "", e.stepUp()); err != nil {
		t.Fatal(err)
	}
	got = e.keysSeen(c.app.App)
	if len(got) != 2 {
		t.Fatalf("new inline keys: %+v", got)
	}
	wantKeys(t, got[1], map[string]*tokenstest.Key{"k3": k3})
	// The app.keys_seen entry follows app.changed in the log.
	ev := e.audit.Entries()
	last := -1
	for i, a := range ev {
		if a.Event == core.EventAppChanged {
			last = i
		}
	}
	if last < 0 || last+1 >= len(ev) || ev[last+1].Event != core.EventAppKeysSeen {
		t.Fatal("app.keys_seen isn't written with app.changed")
	}

	// A JWKS URL: the fetched set is logged at registration; a set served later is logged before a decision or an
	// assertion signed with its key verifies, once.
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	ru := signedRegistration(k1)
	ru.JWKS, ru.JWKSURL = nil, e.jwks.url()
	u := e.register(&ru)
	u.sign = k1
	got = e.keysSeen(u.app.App)
	if len(got) != 1 || got[0].Source != "jwks_url" || got[0].JWKSURL != e.jwks.url() {
		t.Fatalf("URL registration: %+v", got)
	}
	wantKeys(t, got[0], map[string]*tokenstest.Key{"k1": k1})
	want := core.ClientDecisionWant{User: core.UserID(e.owner), Approval: decisionApproval}
	var d core.ClientDecision
	if _, err := e.reg.VerifyDecision(e.ctx, e.wsp, u.app.App, u.decision(e.owner, nil), want); err != nil {
		t.Fatal(err)
	}
	if got := e.keysSeen(u.app.App); len(got) != 1 {
		t.Fatalf("a logged set was logged again: %+v", got)
	}
	e.clock.Advance(2 * time.Minute)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k2": k2}))
	u.sign, u.kid = k2, "k2"
	d, err = e.reg.VerifyDecision(e.ctx, e.wsp, u.app.App, u.decision(e.owner, nil), want)
	if err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	got = e.keysSeen(u.app.App)
	if len(got) != 2 || got[1].Source != "jwks_url" {
		t.Fatalf("rotated set: %+v", got)
	}
	wantKeys(t, got[1], map[string]*tokenstest.Key{"k2": k2})
	if d.KeyThumbprint != k2.JKT() {
		t.Fatalf("decision key %s", d.KeyThumbprint)
	}
	if code := e.authenticate(u.assertion(nil)); code != "unsupported_grant_type" {
		t.Fatalf("assertion with the rotated key: %s", code)
	}
	if got := e.keysSeen(u.app.App); len(got) != 2 {
		t.Fatalf("the rotated set was logged again: %+v", got)
	}
	// A set fetched for client authentication alone is logged too.
	e.clock.Advance(2 * time.Minute)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k3": k3}))
	u.sign, u.kid = k3, "k3"
	if code := e.authenticate(u.assertion(nil)); code != "unsupported_grant_type" {
		t.Fatalf("assertion with a new key: %s", code)
	}
	got = e.keysSeen(u.app.App)
	if len(got) != 3 {
		t.Fatalf("set fetched for authentication: %+v", got)
	}
	wantKeys(t, got[2], map[string]*tokenstest.Key{"k3": k3})
}

// A set the cache refetched on its own (the cached one past its lifetime, the same kid now another key) is logged
// before the decision or the assertion it verified is accepted, as a set fetched for an unknown kid is.
func TestAppKeysSeenCachedSetRefetched(t *testing.T) {
	e := setup(t)
	k1, k2, k3 := tokenstest.NewES256(), tokenstest.NewEd25519(), tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := signedRegistration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	u := e.register(&r)
	u.sign = k1
	want := core.ClientDecisionWant{User: core.UserID(e.owner), Approval: decisionApproval}

	// The decision path: past the set's lifetime, the URL serves k2 under the same kid.
	e.clock.Advance(2 * time.Hour)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k2}))
	u.sign = k2
	before := e.jwks.fetches.Load()
	if _, err := e.reg.VerifyDecision(e.ctx, e.wsp, u.app.App, u.decision(e.owner, nil), want); err != nil {
		t.Fatal(err)
	}
	if n := e.jwks.fetches.Load(); n != before+1 {
		t.Fatalf("fetches %d → %d: not the cached path's refetch", before, n)
	}
	got := e.keysSeen(u.app.App)
	if len(got) != 2 {
		t.Fatalf("refetched set for a decision: %+v", got)
	}
	wantKeys(t, got[1], map[string]*tokenstest.Key{"k1": k2})

	// The client authentication path, the same way.
	e.clock.Advance(2 * time.Hour)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k3}))
	u.sign = k3
	before = e.jwks.fetches.Load()
	if code := e.authenticate(u.assertion(nil)); code != "unsupported_grant_type" {
		t.Fatalf("assertion: %s", code)
	}
	if n := e.jwks.fetches.Load(); n != before+1 {
		t.Fatalf("fetches %d → %d: not the cached path's refetch", before, n)
	}
	got = e.keysSeen(u.app.App)
	if len(got) != 3 {
		t.Fatalf("refetched set for an assertion: %+v", got)
	}
	wantKeys(t, got[2], map[string]*tokenstest.Key{"k1": k3})
}

// A set fetched from a URL the app no longer has (it changed while the set was in use) or for an app that is gone is
// refused with the caller's refusal and logged nowhere: it isn't the app's key set.
func TestAppKeysSeenRefusesAMovedSource(t *testing.T) {
	e := setup(t)
	k1 := tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := signedRegistration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	u := e.register(&r)
	inline := e.register(nil)
	set, err := tokens.ParseClientJWKS(jwksOf(map[string]*tokenstest.Key{"k9": tokenstest.NewES256()}))
	if err != nil {
		t.Fatal(err)
	}
	moved := errors.New("moved")
	for name, c := range map[string]struct {
		app core.AppID
		url string
	}{
		"another URL":        {u.app.App, "https://elsewhere.test/jwks"},
		"an inline app":      {inline.app.App, e.jwks.url()},
		"an app that's gone": {"app_bbbbbbbbbbbbbbbbbbbbbbbbbb", e.jwks.url()},
	} {
		if err := e.reg.URLKeysSeenForTest(e.ctx, e.wsp, c.app, c.url, set, moved); !errors.Is(err, moved) {
			t.Errorf("%s: %v", name, err)
		}
		if got := e.keysSeen(c.app); len(got) > 1 {
			t.Errorf("%s: logged %+v", name, got)
		}
	}
	// The app's own URL: logged.
	if err := e.reg.URLKeysSeenForTest(e.ctx, e.wsp, u.app.App, e.jwks.url(), set, moved); err != nil {
		t.Fatal(err)
	}
	if got := e.keysSeen(u.app.App); len(got) != 2 {
		t.Fatalf("the app's own URL: %+v", got)
	}
}
