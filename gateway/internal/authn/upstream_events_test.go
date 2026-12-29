package authn_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// ADR-0027 §8: a provider's signed deprovisioning event ends what the person's link admitted, as the host's offboard
// command does. The events are made by the conformance fake as Zitadel's Actions v2 send them.

const eventsSecret = "zitadel-target-signing-key-0123"

// takeEvents turns on the provider's events: the secret, Security Event Tokens when jwt, and the subject's pointer
// (Zitadel's /aggregateID for JSON events; a token's /sub_id/sub with jwt alone). A JSON event's type is at
// /event_type, as Zitadel's.
func (u *upWorld) takeEvents(secret string, jwt bool) {
	u.t.Helper()
	pv, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		u.t.Fatal(err)
	}
	sub := "/aggregateID"
	if jwt && secret == "" {
		sub = "/sub_id/sub"
	}
	in := upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID, ClientAuth: pv.ClientAuth,
		EventsSecret: ptr(secret), EventsJWT: ptr(jwt), EventsSubject: ptr(sub), EventsType: ptr("/event_type")}
	if _, err := u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{Host: true}); err != nil {
		u.t.Fatal(err)
	}
}

// event delivers e as the fake makes it, with its signature header when signed.
func (u *upWorld) event(e fakes.OIDCEvent) error {
	u.t.Helper()
	if e.URL == "" {
		e.URL = u.up.EventsURL(u.idp)
	}
	body, sig, err := u.op.EventBody(e)
	if err != nil {
		u.t.Fatal(err)
	}
	h := http.Header{"Content-Type": {"application/json"}}
	if sig != "" {
		h.Set("ZITADEL-Signature", sig)
	}
	return u.up.Event(u.ctx, u.idp, h, body)
}

func (u *upWorld) deprovisioned() []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range u.audit.Entries() {
		if e.Event == audit.EventUpstreamDeprovisioned {
			out = append(out, e)
		}
	}
	return out
}

// A signed user.deactivated ends the person's sessions and token families, makes the link need a fresh sign-in,
// and is audited once: delivered again (a retry, a replay) it is accepted and changes nothing.
func TestUpstreamEventEndsWhatTheLinkAdmitted(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	si, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	fam := u.insertFamily(bob)
	carol, _ := u.member("carol")
	u.mustLink(carol, "carol")
	other, err := u.signIn("carol")
	if err != nil {
		t.Fatal(err)
	}
	u.takeEvents(eventsSecret, false)

	ev := fakes.OIDCEvent{Type: "user.deactivated", Subject: "bob", Secret: eventsSecret}
	if err := u.event(ev); err != nil {
		t.Fatalf("event: %v", err)
	}
	_, err = u.auth(si.Cookie)
	code(t, err, problem.UpstreamAuthFailed) // the link needs a fresh sign-in
	if !u.familyRevoked(fam) {
		t.Fatal("the person's token family survived the event")
	}
	if _, err := u.auth(other.Cookie); err != nil {
		t.Fatalf("another person's session ended: %v", err)
	}
	got := u.deprovisioned()
	if len(got) != 1 || got[0].Fields["user"] != string(bob) || got[0].Fields["sub"] != "bob" ||
		got[0].Fields["via"] != "event" || got[0].Fields["body_sha256"] == nil || got[0].Fields["event_type"] != "user.deactivated" {
		t.Fatalf("entries %+v", got)
	}
	// The same delivery again (the same body: the fake's event at the same time) is accepted and ends nothing twice,
	// also a little later, while it is still fresh.
	u.clock.Advance(time.Second)
	ev.At = u.clock.Now().Add(-time.Second)
	if err := u.event(ev); err != nil {
		t.Fatalf("a replay: %v", err)
	}
	if n := len(u.deprovisioned()); n != 1 {
		t.Fatalf("%d entries after a replay", n)
	}
	// Once its time is past the tolerance the delivery is forgotten, and a replay of it is refused as too old.
	u.clock.Advance(upstream.EventTolerance)
	code(t, u.event(ev), problem.Unauthenticated)
	if n := len(u.deprovisioned()); n != 1 {
		t.Fatalf("%d entries after a late replay", n)
	}
	// The person signs in afresh at the provider (reactivated there): a new session works.
	again, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.auth(again.Cookie); err != nil {
		t.Fatal(err)
	}
	// An event for a subject with no link here is accepted and changes nothing.
	if err := u.event(fakes.OIDCEvent{Type: "user.removed", Subject: "nobody", Secret: eventsSecret}); err != nil {
		t.Fatal(err)
	}
}

// An event that isn't signed for the provider or isn't fresh is refused (unauthenticated) and ends nothing; a
// provider that takes no events answers not_found.
func TestUpstreamEventRefusals(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	si, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	ev := fakes.OIDCEvent{Type: "user.deactivated", Subject: "bob", Secret: eventsSecret}
	code(t, u.event(ev), problem.NotFound) // no events configured

	u.takeEvents(eventsSecret, false)
	for name, e := range map[string]fakes.OIDCEvent{
		"another secret":           {Type: "user.deactivated", Subject: "bob", Secret: "another-secret-of-16-chars"},
		"unsigned":                 {Type: "user.deactivated", Subject: "bob"},
		"stale":                    {Type: "user.deactivated", Subject: "bob", Secret: eventsSecret, At: u.clock.Now().Add(-6 * time.Minute)},
		"from the future":          {Type: "user.deactivated", Subject: "bob", Secret: eventsSecret, At: u.clock.Now().Add(2 * time.Minute)},
		"a JWS without events_jwt": {Type: "user.deactivated", Subject: "bob", JWT: true},
	} {
		if err := u.event(e); err == nil {
			t.Fatalf("%s: accepted", name)
		} else {
			code(t, err, problem.Unauthenticated)
		}
	}
	// A body changed after signing.
	body, sig, err := u.op.EventBody(ev)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(strings.Replace(string(body), `"bob"`, `"bo0"`, 1))
	code(t, u.up.Event(u.ctx, u.idp, http.Header{"Zitadel-Signature": {sig}}, tampered), problem.Unauthenticated)
	// Two signature headers: which one counts is ambiguous.
	code(t, u.up.Event(u.ctx, u.idp, http.Header{"Zitadel-Signature": {sig}, "X-Other-Signature": {sig}}, body),
		problem.Unauthenticated)

	if _, err := u.auth(si.Cookie); err != nil {
		t.Fatalf("a refused event ended the session: %v", err)
	}
	if n := len(u.deprovisioned()); n != 0 {
		t.Fatalf("%d entries for refused events", n)
	}
}

// With events_jwt, a Security Event Token signed by the provider's key, for this gateway's events URL, is taken, with
// or without the target's signature header; any other JWS the provider signed (an ID token, a token for another
// audience, one without events) is not an event.
func TestUpstreamEventJWS(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	si, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	u.takeEvents("", true)
	pv, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]fakes.OIDCEvent{
		"typ JWT":                          {Subject: "bob", JWT: true, Typ: "JWT"},
		"no typ":                           {Subject: "bob", JWT: true, Typ: "-"},
		"another audience":                 {Subject: "bob", JWT: true, Audience: pv.ClientID},
		"another issuer":                   {Subject: "bob", JWT: true, Issuer: "https://other.example"},
		"no events":                        {Subject: "bob", JWT: true, Omit: []string{"events"}},
		"no iat":                           {Subject: "bob", JWT: true, Omit: []string{"iat"}},
		"no jti":                           {Subject: "bob", JWT: true, Omit: []string{"jti"}},
		"an event's value isn't an object": {Subject: "bob", JWT: true, EventValue: "disabled"},
		"an event's value is null":         {Subject: "bob", JWT: true, EventValue: json.RawMessage("null")},
		"stale":                            {Subject: "bob", JWT: true, At: u.clock.Now().Add(-6 * time.Minute)},
	} {
		t.Run(name, func(t *testing.T) { code(t, u.event(e), problem.Unauthenticated) })
	}
	// The provider's own ID token (a sign-in's) posted as an event is refused.
	res, err := u.up.CompleteRequest(u.ctx, u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "bob"}), u.binder)
	if err != nil {
		t.Fatal(err)
	}
	code(t, u.up.Event(u.ctx, u.idp, http.Header{}, []byte(res.IDToken)), problem.Unauthenticated)
	if _, err := u.auth(si.Cookie); err != nil {
		t.Fatalf("a refused token ended the session: %v", err)
	}

	if err := u.event(fakes.OIDCEvent{Subject: "bob", JWT: true}); err != nil {
		t.Fatalf("a Security Event Token: %v", err)
	}
	_, err = u.auth(si.Cookie)
	code(t, err, problem.UpstreamAuthFailed) // the link needs a fresh sign-in
	if got := u.deprovisioned(); len(got) != 1 || got[0].Fields["event_type"] != fakes.SETAccountDisabled {
		t.Fatalf("entries %+v", got)
	}

	// Both: the token and the secret's header (its subject read from the token's claims).
	u.takeEvents(eventsSecret, true)
	in := upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID, ClientAuth: pv.ClientAuth, EventsSubject: ptr("/sub_id/sub")}
	if _, err := u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{Host: true}); err != nil {
		t.Fatal(err)
	}
	if err := u.event(fakes.OIDCEvent{Subject: "bob", JWT: true, Secret: eventsSecret}); err != nil {
		t.Fatalf("a token with the secret's header: %v", err)
	}
}

// Changing where an event's subject is read picks whom events end: it takes a step-up, as turning events on does.
func TestUpstreamEventsSubjectNeedsAStepUp(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.takeEvents(eventsSecret, false)
	pv, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	in := upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID, ClientAuth: pv.ClientAuth, EventsSubject: ptr("/userID")}
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{})
	code(t, err, problem.StepUpRequired)
	// The type's pointer only names the audit's field: no step-up.
	if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID,
		ClientAuth: pv.ClientAuth, EventsType: ptr("/type")}, upstream.ChangeOptions{}); err != nil {
		t.Fatalf("events_type: %v", err)
	}
	if _, err := u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{StepUp: true}); err != nil {
		t.Fatalf("with a step-up: %v", err)
	}
	if got, _ := u.up.Provider(u.ctx, u.idp); got.Settings.EventsSubject() != "/userID" {
		t.Fatalf("subject %s", got.Settings.EventsSubject())
	}
}

// The host's offboard ends a person's link as an event would, by subject or for a user.
func TestUpstreamOffboard(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	si, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	fam := u.insertFamily(bob)
	user, err := u.up.Offboard(u.ctx, u.idp, "bob")
	if err != nil || user != bob {
		t.Fatalf("offboard: %v %v", user, err)
	}
	_, err = u.auth(si.Cookie)
	code(t, err, problem.UpstreamAuthFailed) // the link needs a fresh sign-in
	if !u.familyRevoked(fam) {
		t.Fatal("the token family survived the offboard")
	}
	if got := u.deprovisioned(); len(got) != 1 || got[0].Fields["via"] != "host" {
		t.Fatalf("entries %+v", got)
	}
	_, err = u.up.Offboard(u.ctx, u.idp, "nobody")
	code(t, err, problem.NotFound)

	carol, _ := u.member("carol")
	u.mustLink(carol, "carol")
	links, err := u.up.OffboardUser(u.ctx, carol)
	if err != nil || len(links) != 1 || links[0].Subject != "carol" {
		t.Fatalf("offboard user: %+v %v", links, err)
	}
	dave, _ := u.member("dave")
	_, err = u.up.OffboardUser(u.ctx, dave)
	code(t, err, problem.NotFound)
}
