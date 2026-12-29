package upstream

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/keywrap"
)

// Deprovisioning (ADR-0027 §8). A provider that can tell kelso when a person is deactivated, locked or removed posts
// an event to EventsPath+idp; kelso ends what that person's link admitted at once, instead of at the next recheck:
// the link drops its refresh token and needs a fresh sign-in the gateway accepts after the event (the web sessions
// that began before end), the person's token families are revoked, and upstream.deprovisioned is appended. The
// membership stays, as with the recheck's definitive answer: removing someone from the team is the team's own act.
//
// The endpoint is generic. An event is authenticated in one of two ways, whichever the provider's settings enable:
//
//   - a shared secret (events_secret): the request carries a header named *-Signature whose value is
//     t=<unix seconds>,v1=<hex HMAC-SHA256 over "<t>.<body>">[,v1=…] (the scheme Zitadel's Actions v2 targets send in
//     ZITADEL-Signature, and other webhook senders use too); t must be within EventTolerance before now (and no more
//     than the provider's skew after it);
//   - a Security Event Token (RFC 8417) signed by a key of the provider's JWKS (events_jwt): the body is a compact JWS
//     whose header's typ is secevent+jwt, and whose claims name the provider's issuer (iss), the gateway's events
//     URL as their audience (aud), their time (iat) and at least one event (events, an object of event type URIs).
//     Its time is the signature header's when one verifies too, else its iat, held to the same window. An ID,
//     access or logout token the provider signed is none of that (wrong typ, no events claim, or another
//     audience), and is refused.
//
// With events_jwt off a JWS body is refused; an HMAC-signed body is a JSON object. events_subject (an RFC 6901 JSON
// pointer, default /sub) finds the person's subject in the event (the SET's claims), matched as (the provider's
// issuer, sub) among this workspace's links only. The event's type, for the audit, is a SET's event type URIs, or the
// string at events_type (another pointer, default /type as in CloudEvents) in a JSON event. Which events are sent is
// the provider's configuration: kelso ends the subject's link for every event it accepts. A delivery is recorded by its
// body's SHA-256 while its time can still be accepted, so a replay or a retry of the same body ends nothing twice and
// is logged once (idempotent); an event for a subject without a link changes nothing. Every answer to an accepted
// event is the same (202, as RFC 8935 §2.2 has a push recipient acknowledge a SET), so the endpoint doesn't tell who
// is linked.

// EventsPath is where a provider posts its deprovisioning events, followed by the provider's id.
const EventsPath = "/auth/upstream/events/"

// EventTolerance is how old an event's time may be (ADR-0027 §8): the default tolerance of the signature scheme
// (Zitadel's Actions v2 signing uses 5 minutes), which is also how long a delivered body is remembered.
const EventTolerance = 5 * time.Minute

// DefaultEventsSubject is the JSON pointer to the subject in an event when the provider's settings name none.
const DefaultEventsSubject = "/sub"

// DefaultEventsType is the JSON pointer to a JSON event's type when the provider's settings name none: CloudEvents'
// type attribute.
const DefaultEventsType = "/type"

// SecEventTyp is the JOSE typ of a Security Event Token (RFC 8417 §2.3).
const SecEventTyp = "secevent+jwt"

// EventsURL is the URL a provider posts its events for provider idp to.
func (s *Service) EventsURL(idp core.IdentityProviderID) string {
	return s.cfg.PublicOrigin + EventsPath + string(idp)
}

func eventsSecretAAD(wsp core.WorkspaceID, idp core.IdentityProviderID) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "identity_providers", string(idp), "events_secret", "1")
}

// EventsSubject is the pointer the provider's events carry the subject at.
func (s Settings) EventsSubject() string {
	if s.EventsSubjectPtr == "" {
		return DefaultEventsSubject
	}
	return s.EventsSubjectPtr
}

// EventsType is the pointer the provider's JSON events carry their type at.
func (s Settings) EventsType() string {
	if s.EventsTypePtr == "" {
		return DefaultEventsType
	}
	return s.EventsTypePtr
}

// eventRefused is the one answer to an event that isn't accepted: unauthenticated, whatever failed (the reason is
// logged).
func (s *Service) eventRefused(idp core.IdentityProviderID, reason string) error {
	s.cfg.Log.Info("upstream event refused", "workspace", s.wsp(), "idp", string(idp), "reason", reason)
	return kelso.New(problem.Unauthenticated, "the event isn't signed for this provider")
}

// Event handles one event posted for provider idp (header and body as received; the API bounds the body as
// any body sent without signing in).
// nil means it was accepted: the subject's link ended, it had been delivered before, or the subject has no link.
// not_found when the provider doesn't exist or takes no events; unauthenticated when the event isn't authentic or
// fresh; invalid_input when its payload names no subject.
func (s *Service) Event(ctx context.Context, idp core.IdentityProviderID, header http.Header, body []byte) error {
	off := kelso.New(problem.NotFound, "the provider takes no events")
	p, err := s.provider(ctx, idp)
	if kelso.CodeOf(err) == problem.NotFound {
		return off
	}
	if err != nil {
		return err
	}
	if !p.EventsSecretSet && !p.Settings.EventsJWT {
		return off
	}
	now := s.now()
	ev, err := s.authenticEvent(ctx, p, header, body, now)
	if err != nil {
		return err
	}
	sub, err := eventSubject(ev.payload, p.Settings.EventsSubject())
	if err != nil {
		return err
	}
	at := ev.at
	hash := sha256.Sum256(body)
	var ended *Link
	err = s.tx(ctx, func(q *store.Queries) error {
		if _, err := q.UpstreamEventSweep(ctx, s.wsp(), now); err != nil {
			return internal("sweep events", err)
		}
		exp := at.Add(EventTolerance + p.Settings.Skew())
		if _, err := q.UpstreamEventSeen(ctx, store.UpstreamEventSeenParams{WorkspaceID: s.wsp(), IdpID: string(p.ID),
			BodyHash: hash[:], ExpiresAt: exp, Now: now}); store.IsNotFound(err) {
			return nil // delivered before: done then
		} else if err != nil {
			return internal("record event", err)
		}
		f := map[string]any{"via": "event", "body_sha256": hex.EncodeToString(hash[:])}
		if len(ev.types) > 0 {
			f["event_type"] = strings.Join(ev.types, " ")
		}
		l, err := s.end(ctx, q, p, sub, f)
		ended = l
		return err
	})
	if err == nil && ended != nil {
		s.dropChecks(ended.User)
	}
	return err
}

// event is an authentic event: its time, its JSON payload and its types (for the audit).
type event struct {
	at      time.Time
	payload []byte
	types   []string
}

// authenticEvent checks an event's signature, form and time.
func (s *Service) authenticEvent(ctx context.Context, p Provider, header http.Header, body []byte, now time.Time) (event, error) {
	var ev event
	signed := false
	if p.EventsSecretSet {
		if v, ok := signatureHeader(header); ok {
			secret, err := s.open(ctx, eventsSecretAAD(s.cfg.Workspace, p.ID), p.eventsSecret)
			if err != nil {
				return event{}, err
			}
			t, err := verifySignature(v, body, secret)
			clear(secret)
			if err != nil {
				return event{}, s.eventRefused(p.ID, err.Error())
			}
			ev.at, signed = t, true
		}
	}
	ev.payload = body
	if compact := strings.TrimSpace(string(body)); isCompactJWS(compact) {
		if !p.Settings.EventsJWT {
			return event{}, s.eventRefused(p.ID, "jws events are off")
		}
		j, err := evidence.ParseJWS(compact)
		if err != nil {
			return event{}, s.eventRefused(p.ID, "malformed jws")
		}
		if err := s.verifyEventJWS(ctx, p, j); err != nil {
			return event{}, err
		}
		iat, types, err := secEvent(j, p.Issuer, s.EventsURL(p.ID))
		if err != nil {
			return event{}, s.eventRefused(p.ID, err.Error())
		}
		if !signed {
			ev.at = iat
		}
		ev.payload, ev.types, signed = j.Payload, types, true
	} else if signed {
		if t, ok := pointerString(body, p.Settings.EventsType()); ok {
			ev.types = []string{t}
		}
	}
	if !signed {
		return event{}, s.eventRefused(p.ID, "no signature")
	}
	switch {
	case now.Sub(ev.at) > EventTolerance:
		return event{}, s.eventRefused(p.ID, "too old")
	case ev.at.Sub(now) > p.Settings.Skew():
		return event{}, s.eventRefused(p.ID, "in the future")
	}
	var probe struct {
		Nonce *json.RawMessage `json:"nonce"`
	}
	if err := json.Unmarshal(ev.payload, &probe); err != nil {
		return event{}, kelso.New(problem.InvalidInput, "the event is not a JSON object")
	}
	if probe.Nonce != nil {
		return event{}, s.eventRefused(p.ID, "an id token is no event")
	}
	return ev, nil
}

// secEvent checks that a verified JWS is a Security Event Token for this gateway (RFC 8417 §2.2): typ secevent+jwt
// (optionally application/…), iss the provider's issuer, aud (a string or a list) naming audience, an iat, a jti,
// and an events claim with at least one event type, each a JSON object. It returns the iat and the event types,
// sorted.
func secEvent(j evidence.JWS, issuer, audience string) (time.Time, []string, error) {
	typ := strings.ToLower(j.Typ)
	if typ != SecEventTyp && typ != "application/"+SecEventTyp {
		return time.Time{}, nil, errors.New("jws typ is not " + SecEventTyp)
	}
	d := json.NewDecoder(bytes.NewReader(j.Payload))
	d.UseNumber()
	var c struct {
		Iss    string                     `json:"iss"`
		Aud    json.RawMessage            `json:"aud"`
		Iat    *json.Number               `json:"iat"`
		Jti    string                     `json:"jti"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := d.Decode(&c); err != nil {
		return time.Time{}, nil, errors.New("set claims")
	}
	if c.Iss != issuer {
		return time.Time{}, nil, errors.New("set iss")
	}
	var auds []string
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		auds = []string{one}
	} else if json.Unmarshal(c.Aud, &auds) != nil {
		return time.Time{}, nil, errors.New("set aud")
	}
	if !slices.Contains(auds, audience) {
		return time.Time{}, nil, errors.New("set aud")
	}
	if c.Iat == nil {
		return time.Time{}, nil, errors.New("set iat")
	}
	sec, err := c.Iat.Int64()
	if err != nil {
		return time.Time{}, nil, errors.New("set iat")
	}
	if c.Jti == "" {
		return time.Time{}, nil, errors.New("set jti")
	}
	if len(c.Events) == 0 {
		return time.Time{}, nil, errors.New("set events")
	}
	types := make([]string, 0, len(c.Events))
	for k, v := range c.Events {
		if _, err := objectOf(v); err != nil {
			return time.Time{}, nil, errors.New("set event " + k + " is not an object")
		}
		types = append(types, k)
	}
	slices.Sort(types)
	return time.Unix(sec, 0).UTC(), types, nil
}

// verifyEventJWS checks a JWS event's signature with a key of the provider's JWKS. Keys not cached (or no longer
// fresh) are fetched as for an ID token; a kid the fresh keys don't have makes at most one refetch per provider per
// jwksRefetchEvery: anyone can post to the endpoint, and must not make the gateway fetch the provider's keys at will.
func (s *Service) verifyEventJWS(ctx context.Context, p Provider, j evidence.JWS) error {
	doc, err := s.discovery(ctx, p)
	if err != nil {
		return err
	}
	now := s.now()
	s.mu.Lock()
	k, ok := key{}, false
	ks := s.jwks[p.ID]
	fresh := ks != nil && ks.jwksURI == doc.JWKSURI && now.Sub(ks.fetched) < jwksTTL
	if fresh {
		k, ok = pick(ks.keys, j.Kid, j.Alg)
	}
	if !ok && fresh && now.Sub(s.eventRefetch[p.ID]) < jwksRefetchEvery {
		s.mu.Unlock()
		return s.eventRefused(p.ID, "unknown kid")
	}
	if !ok && fresh {
		s.eventRefetch[p.ID] = now
	}
	s.mu.Unlock()
	if !ok {
		if k, err = s.keyFor(ctx, p, doc, j.Kid, j.Alg); err != nil {
			if kelso.CodeOf(err) == problem.UpstreamAuthFailed {
				return s.eventRefused(p.ID, "unknown kid")
			}
			return err
		}
	}
	if err := j.VerifySignature(k.UpstreamKey); err != nil {
		return s.eventRefused(p.ID, "jws signature")
	}
	return nil
}

// objectOf decodes raw as a JSON object.
func objectOf(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

func isCompactJWS(s string) bool {
	return strings.Count(s, ".") == 2 && !strings.ContainsAny(s, "{}\" \n\t")
}

// signatureHeader returns the one value of the one request header named *-Signature.
func signatureHeader(h http.Header) (string, bool) {
	var v []string
	for name, vals := range h {
		if strings.HasSuffix(strings.ToLower(name), "-signature") {
			v = append(v, vals...)
		}
	}
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// verifySignature checks a t=…,v1=… signature over body with secret and returns its time.
func verifySignature(v string, body, secret []byte) (time.Time, error) {
	var ts string
	var sigs [][]byte
	for _, part := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return time.Time{}, errors.New("signature header")
		}
		switch k {
		case "t":
			if ts != "" {
				return time.Time{}, errors.New("signature header: two times")
			}
			ts = val
		case "v1":
			b, err := hex.DecodeString(val)
			if err != nil || len(b) != sha256.Size {
				return time.Time{}, errors.New("signature header: v1")
			}
			sigs = append(sigs, b)
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || ts == "" || len(sigs) == 0 {
		return time.Time{}, errors.New("signature header")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	want := mac.Sum(nil)
	for _, sig := range sigs {
		if hmac.Equal(sig, want) {
			return time.Unix(sec, 0).UTC(), nil
		}
	}
	return time.Time{}, errors.New("signature")
}

// SignEvent is the signature header value of body under secret at t (t=…,v1=…), for the conformance fakes and tests.
func SignEvent(t time.Time, body, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	ts := strconv.FormatInt(t.Unix(), 10)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// pointerString is the string at ptr (RFC 6901) in the JSON payload, when there is one.
func pointerString(payload []byte, ptr string) (string, bool) {
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return "", false
	}
	for _, tok := range strings.Split(ptr, "/")[1:] {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch c := v.(type) {
		case map[string]any:
			v = c[tok]
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) {
				v = nil
			} else {
				v = c[i]
			}
		default:
			v = nil
		}
	}
	str, ok := v.(string)
	return str, ok && str != ""
}

// eventSubject reads the subject at ptr (RFC 6901) in the event: a string of 1 to 255 characters.
func eventSubject(payload []byte, ptr string) (string, error) {
	sub, ok := pointerString(payload, ptr)
	if !ok || len(sub) > 255 {
		return "", kelso.New(problem.InvalidInput, "the event names no subject at "+ptr)
	}
	return sub, nil
}

// validPointer reports an RFC 6901 JSON pointer kelso can follow: "/" then tokens, at most 256 characters.
func validPointer(ptr string) bool {
	if !strings.HasPrefix(ptr, "/") || len(ptr) > 256 || !printable(ptr, 1, 256) {
		return false
	}
	for i := 0; i < len(ptr); i++ {
		if ptr[i] == '~' && (i+1 == len(ptr) || (ptr[i+1] != '0' && ptr[i+1] != '1')) {
			return false
		}
	}
	return true
}

// Offboard ends the link of subject sub at provider idp as a deprovisioning event would (the host's
// kelso-gateway admin upstream offboard). It returns the link's user; not_found when the subject has no link.
func (s *Service) Offboard(ctx context.Context, idp core.IdentityProviderID, sub string) (core.UserID, error) {
	p, err := s.provider(ctx, idp)
	if err != nil {
		return "", err
	}
	var ended *Link
	err = s.tx(ctx, func(q *store.Queries) error {
		l, err := s.end(ctx, q, p, sub, map[string]any{"via": "host"})
		ended = l
		return err
	})
	if err != nil {
		return "", err
	}
	if ended == nil {
		return "", kelso.New(problem.NotFound, "no link for that subject at the provider")
	}
	s.dropChecks(ended.User)
	return ended.User, nil
}

// OffboardUser ends every link of user (kelso-gateway admin upstream offboard --user); not_found without one.
func (s *Service) OffboardUser(ctx context.Context, user core.UserID) ([]Link, error) {
	if ids.Check(ids.PrefixUser, string(user)) != nil {
		return nil, kelso.New(problem.NotFound, "user")
	}
	links, err := s.Links(ctx, user)
	if err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return nil, kelso.New(problem.NotFound, "the user has no link")
	}
	for _, l := range links {
		if _, err := s.Offboard(ctx, l.IdP, l.Subject); err != nil && kelso.CodeOf(err) != problem.NotFound {
			return nil, err
		}
	}
	return links, nil
}

// end ends, in q's transaction, what the link of sub at p admitted: nil (and nothing changes) when there is none.
func (s *Service) end(ctx context.Context, q *store.Queries, p Provider, sub string, f map[string]any) (*Link, error) {
	r, err := q.UpstreamLinkBySubject(ctx, s.wsp(), string(p.ID), p.Issuer, sub)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, internal("find link", err)
	}
	l := linkOf(r)
	if _, err := q.UpstreamLinkEnd(ctx, s.now(), s.wsp(), l.ID); err != nil {
		return nil, internal("end link", err)
	}
	if err := s.endAdmitted(ctx, q, []string{string(l.User)}, "upstream_deprovisioned"); err != nil {
		return nil, err
	}
	f["user"], f["idp"], f["link"], f["iss"], f["sub"] = string(l.User), string(p.ID), l.ID, l.Issuer, l.Subject
	if err := s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamDeprovisioned, f); err != nil {
		return nil, err
	}
	if err := q.UpstreamNotifyEnded(ctx, s.wsp(), string(l.User)); err != nil {
		return nil, internal("notify", err)
	}
	return &l, nil
}

// dropChecks forgets what this process cached of user's recheck, so the next request reads the links again.
func (s *Service) dropChecks(user core.UserID) {
	s.mu.Lock()
	delete(s.checks, user)
	s.mu.Unlock()
}

// EndedChannel is the notification channel on which every process hears that a user's links changed
// (UpstreamNotifyEnded): Listen on it and pass each payload to Ended.
const EndedChannel = "upstream_ended"

// Ended is a notification on EndedChannel: payload "<workspace>:<user>" names the user whose cached recheck goes (other
// workspaces' are ignored); "" (a reconnection, after which notifications may have been lost) forgets every user's.
func (s *Service) Ended(payload string) {
	if payload == "" {
		s.mu.Lock()
		s.checks = map[core.UserID]checked{}
		s.mu.Unlock()
		return
	}
	wsp, user, ok := strings.Cut(payload, ":")
	if !ok || wsp != s.wsp() {
		return
	}
	s.dropChecks(core.UserID(user))
}

// sealEventsSecret seals an events secret for provider p.
func (s *Service) sealEventsSecret(ctx context.Context, p core.IdentityProviderID, secret string) (*sealed, error) {
	sl, err := s.seal(ctx, eventsSecretAAD(s.cfg.Workspace, p), []byte(secret))
	if err != nil {
		return nil, err
	}
	return &sl, nil
}

// eventsSecretOf is the sealed events secret of a provider row.
func eventsSecretOf(r store.IdentityProvider) (sealed, bool) {
	if r.EventsSecretEnc == nil || r.EventsSecretKref == nil {
		return sealed{}, false
	}
	return sealed{enc: r.EventsSecretEnc, w: keys.Wrapped{DEK: r.EventsSecretWdek, KeyRef: *r.EventsSecretKref}}, true
}
