package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// ADR-0027 §8: the provider posts its signed events without a session or the Kelso-Client header; the event's signature
// is its authentication.
func TestUpstreamEventOverHTTP(t *testing.T) {
	h := newUpHTTP(t)
	w := newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Upstream, c.UpstreamSignIn = core.WorkspaceID(h.boot.WorkspaceID), h.up, &upSignIn{}
	})
	w.wsp = core.WorkspaceID(h.boot.WorkspaceID)
	ps, err := h.up.Providers(context.Background())
	if err != nil || len(ps) != 1 {
		t.Fatalf("providers %v %v", ps, err)
	}
	pv := ps[0]
	const secret = "the-target-signing-key-0123"
	if _, err := h.up.Update(context.Background(), pv.ID, upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID,
		ClientAuth: pv.ClientAuth, EventsSecret: ptrTo(secret), EventsSubject: ptrTo("/aggregateID")},
		upstream.ChangeOptions{Host: true}); err != nil {
		t.Fatal(err)
	}
	path := upstream.EventsPath + string(pv.ID)
	post := func(e fakes.OIDCEvent, extra ...string) resp {
		t.Helper()
		body, sig, err := h.op.EventBody(e)
		if err != nil {
			t.Fatal(err)
		}
		hdr := append([]string{"X-Fake-Unauthenticated", "1", "Content-Type", "application/json"}, extra...)
		if sig != "" {
			hdr = append(hdr, "ZITADEL-Signature", sig)
		}
		return w.do(http.MethodPost, path, string(body), hdr...)
	}
	ev := fakes.OIDCEvent{Type: "user.deactivated", Subject: "alice", Secret: secret}
	if r := post(ev); r.code != http.StatusAccepted {
		t.Fatalf("event: %d %s", r.code, r.body)
	}
	if r := post(fakes.OIDCEvent{Type: "user.deactivated", Subject: "alice", Secret: "not-the-target-signing-key"}); r.code != http.StatusUnauthorized {
		t.Fatalf("another secret: %d %s", r.code, r.body)
	}
	if r := post(ev, "Cookie", core.WebSessionCookie+"=x"); !strings.Contains(string(r.body), "Kelso-Client header is required") {
		t.Fatalf("with a cookie and no Kelso-Client: %d %s", r.code, r.body)
	}
	if r := w.do(http.MethodPost, upstream.EventsPath+"idp_aaaaaaaaaaaaaaaaaaaaaaaaaa", "{}", "X-Fake-Unauthenticated", "1"); r.code != http.StatusNotFound {
		t.Fatalf("an unknown provider: %d %s", r.code, r.body)
	}
	var got gen.IdentityProvider
	r := w.send(w.principal(core.ScopeAdminUsers), http.MethodGet, "/v1/admin/identity-providers/"+string(pv.ID), nil)
	r.json(&got)
	if got.EventsSecretSet == nil || !*got.EventsSecretSet || got.EventsUrl == nil || *got.EventsUrl != "https://gw.test"+path ||
		got.EventsSubject == nil || *got.EventsSubject != "/aggregateID" || strings.Contains(string(r.body), secret) {
		t.Fatalf("provider: %d %s", r.code, r.body)
	}
}

// Under per_person /v1/me names the caller's own method, and asks a caller without the passkey they need to add one.
func TestMeNamesThePersonsMethod(t *testing.T) {
	fc := &fakeConfirmSettings{cur: confirm.Settings{Method: core.ConfirmPerPerson}, needed: true}
	w := newWorld(t, func(c *httpapi.Config) { c.ConfirmSettings = fc })
	var me gen.Me
	r := w.send(w.principal(), http.MethodGet, "/v1/me", nil)
	r.json(&me)
	if r.code != http.StatusOK || me.ConfirmationMethod == nil || *me.ConfirmationMethod != gen.ConfirmMethod(core.ConfirmPasskey) ||
		me.PasskeyNeeded == nil || !*me.PasskeyNeeded {
		t.Fatalf("me: %d %s", r.code, r.body)
	}
	fc.needed = false
	me = gen.Me{}
	w.send(w.principal(), http.MethodGet, "/v1/me", nil).json(&me)
	if me.PasskeyNeeded != nil {
		t.Fatalf("passkey_needed without need: %s", r.body)
	}
	var st gen.ConfirmationSettings
	w.send(w.principal(core.ScopeAdminUsers), http.MethodGet, "/v1/admin/settings/confirmations", nil).json(&st)
	if st.Method != gen.ConfirmSetting(core.ConfirmPerPerson) {
		t.Fatalf("settings: %+v", st)
	}
}
