// Package oauth runs OAuth 2 at the broker (06 OAuth apps and callback routing, 06 Putting a credential in):
//
//   - oauth.begin creates the state "<broker id>.<connection id>.<random 128 bit>" and a PKCE (S256) verifier, keeps
//     both for StateTTL, and returns the authorization URL. The gateway (or the local operator, `kelso-broker oauth
//     start`) sends the user there; the provider redirects to the gateway's callback, which routes the code back to
//     this broker by the state.
//   - oauth.complete accepts a code only for a state this broker holds, unexpired, for that connection and slot, and
//     consumes it. It exchanges the code at the manifest's token URL, which must lie inside the connection's "oauth"
//     fence, with the verifier and the app's client secret, and commits the tokens through state.CommitCredential:
//     the identity probe and the account pin and index decide whether they are stored.
//   - Refresh renews an access token inside the broker, single-flight per credential, and commits the rotated tokens
//     before they are used (store.CommitRotated); a refresh whose commit failed is committed first on the next call,
//     never renewed again.
//
// The app (client id and secret) lives in the connection's "app" slot, set only by the local operator. Because a
// code is useless without the secret and the verifier, a gateway that sees the code can't exchange it. The broker
// always uses PKCE and only confidential clients (an app credential always has a secret).
//
// Nothing this package returns or logs carries a token, a code, a verifier or the client secret.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Limits.
const (
	// StateTTL is how long an authorization may take (06: pending state values ≤ 10 min).
	StateTTL = 10 * time.Minute
	// MaxPending bounds the authorizations waiting for their callback, broker-wide.
	MaxPending = 1024
	// MaxPendingPerConnection bounds them per connection, so one connection can't fill the table.
	MaxPendingPerConnection = 16
	// RefreshSkew renews an access token that expires within this time before it is used (06: 60 s).
	RefreshSkew = 60 * time.Second
	// RetryMin and RetryMax bound the wait between renewals whose answers were lost: none before the first retry, then
	// RetryMin, twice as long each time, up to RetryMax.
	RetryMin = 5 * time.Second
	RetryMax = time.Minute
)

// Config configures New.
type Config struct {
	State    *state.State
	BrokerID string
	// RedirectURI is the gateway's callback, "https://<gateway>/oauth/callback", registered with the app. The
	// gateway names its own in Welcome (SetRedirectURI), which wins: it differs from the tunnel origin's when the
	// tunnel has its own listener.
	RedirectURI string
	// HTTP sends token requests. It must dial through the netguard dialer and refuse redirects (outbound.Client).
	HTTP      *http.Client
	UserAgent string
	Now       func() time.Time
	// Apps are the host's OAuth apps in the store of a pool whose workspace an app manages, else nil.
	Apps HostApps
}

// Manager runs the authorization code flow and refreshes. It is safe for concurrent use.
type Manager struct {
	c Config

	mu      sync.Mutex
	pending map[string]pendingAuth // state → authorization
	// reserved counts, by connection, the room a sign-in took before registering a client (reserve), until it adds
	// its authorization or gives up; capacity counts it with the pending ones.
	reserved  map[string]int
	nreserved int
	redirect  string // the redirect URI Begin names now (Config.RedirectURI, then SetRedirectURI)

	flights      sync.Map // credential key → *flight
	stageFlights sync.Map // session → completion channel, only while a begin or exchange runs
}

type pendingAuth struct {
	staging           *stagingAttempt
	authorizeURL      string
	con, slot, source string
	rec               brokerlocal.ConnectionRecord // as Begin read it: the sign-in is for this destination only
	generation        uint64                       // in a broker pool's store (state.NewGeneration), else 0
	verifier          string
	scopes            []string
	// consumer is for whom the sign-in is, zero when that isn't known, and consent the number of what the person agrees to.
	// Both are fixed when it begins: nothing in the callback or the completion can change them.
	consumer store.Consumer
	consent  uint64
	clientID string   // the client the person was asked about
	named    []string // those of scopes that the caller named, for an MCP server's own sign-in
	expires  time.Time
	variant  string  // the auth variant's id (chooseVariant); Complete refuses if the manifest lost it
	kind     string  // the variant to record with the credential (recordedKind)
	redirect string  // the redirect URI the authorization request named; the code exchange names it again
	client   *Client // an MCP server's own sign-in (mcp.go): the client it registered; nil otherwise
	// issuer is the authorization server an MCP sign-in discovered (its metadata's issuer), for the authorization
	// response's iss (RFC 9207); issRequired: that server says it always sends iss.
	issuer      string
	issRequired bool
}

// New returns a Manager.
func New(c Config) (*Manager, error) {
	if c.State == nil || c.BrokerID == "" || c.HTTP == nil {
		return nil, errors.New("oauth: state, broker id and http client are required")
	}
	if !CallbackURL(c.RedirectURI) {
		return nil, errors.New("oauth: the redirect uri must be the gateway's https callback")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.UserAgent == "" {
		c.UserAgent = "kelso-broker"
	}
	m := &Manager{c: c, pending: map[string]pendingAuth{}, redirect: c.RedirectURI}
	c.State.Store().OnGone(m.Forget)
	return m, nil
}

// CallbackPath is the path of the gateway's OAuth callback.
const CallbackPath = "/oauth/callback"

// CallbackURL reports whether u is a gateway OAuth callback URL: a canonical https origin (gatewayid.CanonicalOrigin:
// lower-case host, no default port) followed by CallbackPath, nothing else. The provider compares the redirect URI
// with the app's registered ones as strings, so the broker sends only this one shape.
func CallbackURL(u string) bool {
	origin, ok := strings.CutSuffix(u, CallbackPath)
	if !ok {
		return false
	}
	c, err := gatewayid.CanonicalOrigin(origin)
	return err == nil && c == origin
}

// SetRedirectURI sets the redirect URI later authorizations name: the gateway's callback as its Welcome names it.
// It reports whether u was taken (a CallbackURL). Authorizations already begun keep theirs.
func (m *Manager) SetRedirectURI(u string) bool {
	if !CallbackURL(u) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.redirect = u
	return true
}

// RedirectURI returns the redirect URI the next authorization names.
func (m *Manager) RedirectURI() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.redirect
}

// Begun is the result of Begin: metadata only.
type Begun struct {
	AuthorizeURL string
	State        string
	ClientID     string
	Scopes       []string
	Variant      string // the manifest's OAuth variant that runs; "" for an MCP server's own sign-in
	Generation   uint64 // the sign-in's number in a broker pool's store, else 0
}

func refusal(code, reason string) error { return &grant.Error{Code: code, Reason: reason} }

// Begin starts an authorization for a connection's slot ("default" when empty). scopes must be within the
// manifest's list, as listed or as a person types them (manifest.AskedScopes); none means all of them. An entry another
// requested entry covers is dropped (manifest.RequestedScopes).
// variant names the manifest's oauth2 auth variant to run; empty keeps the kind of the sign-in the slot holds
// (presentKind), and without one runs the first whose scopes hold every requested scope (chooseVariant). source is
// state.SourceTunnel or state.SourceLocal.
func (m *Manager) Begin(ctx context.Context, con, slot string, scopes []string, variant, source string) (Begun, error) {
	return m.begin(ctx, con, slot, scopes, variant, source, "")
}

// begin is Begin for the consumer that the gateway signed (grant.Action.Consumer), if it named one.
func (m *Manager) begin(ctx context.Context, con, slot string, scopes []string, variant, source, signed string) (Begun, error) {
	return m.beginFlow(ctx, con, slot, scopes, variant, source, signed, nil)
}

func (m *Manager) beginFlow(ctx context.Context, con, slot string, scopes []string, variant, source, signed string, staging *stagingAttempt) (Begun, error) {
	slot = slotOf(slot)
	consumer, err := m.c.State.SignInConsumer(source, signed)
	if err != nil {
		return Begun{}, refusal(grantCode(err), "")
	}
	if rec, mf, err := m.record(con, slot); err != nil {
		return Begun{}, err
	} else if staging != nil && (slot != brokerlocal.SlotDefault || mf.Manifest.Account == nil || ownMCPSlot(mf.Manifest, slot)) {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "this connector has no staged OAuth sign-in")
	} else if err := m.c.State.MaySignIn(ctx, con, slot, consumer); err != nil {
		return Begun{}, commitRefusal(err)
	} else if ownMCPSlot(mf.Manifest, slot) {
		if variant != "" {
			return Begun{}, refusal(grant.RefusalRequestMismatch, "the MCP server's own sign-in has no variants")
		}
		return m.beginMCP(ctx, rec, mf, slot, scopes, source, consumer)
	}
	rec, mf, o, err := m.lookup(con, slot)
	if err != nil {
		return Begun{}, err
	}
	if len(scopes) > 64 {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "too many scopes")
	}
	if variant == "" {
		if variant, err = m.presentKind(mf.Manifest, con, slot, scopes); err != nil {
			return Begun{}, err
		}
	}
	variant, o, ok := chooseVariant(mf.Manifest, variant, scopes, o) // token_at.go
	if !ok {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "no such OAuth variant")
	}
	if !manifest.OAuthInFence(o, rec.Fence) {
		// Refused before the person is sent anywhere: the code couldn't be exchanged (tokenRequest checks again).
		return Begun{}, refusal(grant.RefusalFenceViolation, "this connection's fence has no such sign-in: it is for another "+
			"host, or the connection needs a refresh")
	}
	clientID, ok, err := m.appClientID(rec, slot)
	if err != nil {
		return Begun{}, err
	}
	if !ok {
		return Begun{}, m.noApp(rec, slot)
	}
	if len(scopes) == 0 {
		scopes = slices.Clone(o.Scopes)
	}
	if scopes, ok = manifest.AskedScopes(o.Scopes, scopes); !ok {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "scope outside the manifest's list: the sign-in "+variant+
			" can be asked for "+manifest.ScopeChoices(o.Scopes))
	}
	scopes = manifest.RequestedScopes(scopes)
	au, err := netguard.ParseURL(o.AuthorizeURL)
	if err != nil {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "manifest authorize url")
	}
	st := m.c.BrokerID + "." + con + "." + stateSlot(slot) + random(16)
	verifier := random(32)
	sum := sha256.Sum256([]byte(verifier))
	q, err := url.ParseQuery(au.RawQuery)
	if err != nil {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "manifest authorize url")
	}
	redirect := m.RedirectURI()
	own := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect},
		"state": {st}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	if p := scopeParam(o); p != manifest.ScopeParamNone {
		own[p] = []string{strings.Join(scopes, " ")}
	}
	for k, v := range own {
		q[k] = v
	}
	// The other scope parameter, if the manifest's authorize URL carries one, would ask for scopes nobody checked.
	for _, k := range []string{manifest.ScopeParamScope, manifest.ScopeParamUser} {
		if _, mine := own[k]; !mine {
			q.Del(k)
		}
	}
	// Extra parameters the manifest asks for (Google: access_type=offline, prompt=consent), only the allowed keys
	// and values, never replacing one of the broker's own.
	for k, v := range o.AuthorizeParams {
		if _, mine := own[k]; mine || !slices.Contains(manifest.AuthorizeParamsAllowed[k], v) {
			continue
		}
		q.Set(k, v)
	}
	au.RawQuery = q.Encode()
	var gen uint64
	if staging != nil {
		gen = staging.generation
	} else {
		gen, err = m.c.State.NewGeneration()
	}
	if err != nil {
		return Begun{}, refusal(grantCode(err), "")
	}
	consent, err := m.c.State.NewConsent(consumer, gen)
	if err != nil {
		return Begun{}, refusal(grantCode(err), "")
	}
	var room *reservation
	if staging != nil {
		room = staging.room
	}
	if err := m.addPending(st, pendingAuth{staging: staging, authorizeURL: au.String(), con: con, slot: slot, source: source, verifier: verifier, scopes: scopes,
		variant: variant, kind: recordedKind(mf.Manifest, variant, scopes), redirect: redirect, rec: rec, generation: gen,
		consumer: consumer, consent: consent, clientID: clientID}, room); err != nil {
		return Begun{}, err
	}
	return Begun{AuthorizeURL: au.String(), State: st, ClientID: clientID, Scopes: scopes, Variant: variant, Generation: gen}, nil
}

// addPending keeps an authorization for its callback, until StateTTL, within MaxPending and MaxPendingPerConnection.
// With a reservation (reserve) for its connection, it takes that room instead: the check was made when it was taken.
func (m *Manager) addPending(st string, p pendingAuth, r *reservation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r != nil && r.con == p.con && !r.done {
		r.done = true
		m.unreserveLocked(r.con)
	} else if err := m.capacityLocked(p.con); err != nil {
		return err
	}
	if len(p.scopes) == 0 {
		p.scopes = nil // none asked for: what an answer that names none grants isn't known
	}
	p.expires = m.c.Now().Add(StateTTL)
	if p.staging != nil {
		p.expires = p.staging.deadline
	}
	m.pending[st] = p
	return nil
}

// reservation is room for one authorization of a connection, taken before a sign-in asks the server anything.
type reservation struct {
	m    *Manager
	con  string
	done bool // added (addPending) or released; guarded by m.mu
}

// reserve takes room for one authorization of con, or refuses (rate_limited) while as many are in flight as allowed,
// counting the ones other sign-ins reserved. The check and the reservation are one step, so two sign-ins that begin
// together can't both pass it and both register a client with the server: one is refused before it asks anything.
// The caller adds its authorization with the reservation (addPending) or releases it.
func (m *Manager) reserve(con string) (*reservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.capacityLocked(con); err != nil {
		return nil, err
	}
	if m.reserved == nil {
		m.reserved = map[string]int{}
	}
	m.reserved[con]++
	m.nreserved++
	return &reservation{m: m, con: con}, nil
}

// release gives the room back unless addPending took it.
func (r *reservation) release() {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	if !r.done {
		r.done = true
		r.m.unreserveLocked(r.con)
	}
}

func (m *Manager) unreserveLocked(con string) {
	m.nreserved--
	if m.reserved[con]--; m.reserved[con] <= 0 {
		delete(m.reserved, con)
	}
}

// capacityLocked refuses (rate_limited) a new authorization for con while as many are in flight as allowed, the
// reserved ones included, with m.mu held; it drops expired authorizations first.
func (m *Manager) capacityLocked(con string) error {
	now := m.c.Now()
	n := 0
	for k, q := range m.pending {
		if !now.Before(q.expires) {
			if q.client != nil {
				clear(q.client.Secret)
			}
			delete(m.pending, k)
		} else if q.con == con {
			n++
		}
	}
	if len(m.pending)+m.nreserved >= MaxPending || n+m.reserved[con] >= MaxPendingPerConnection {
		return refusal(grant.RefusalRateLimited, "too many authorizations in flight")
	}
	return nil
}

// takeFlow consumes a matching kind of pending authorization: it must be unexpired and for con and slot.
// A state is consumed on the first matching attempt, whatever its outcome.
func (m *Manager) takeFlow(st, con, slot string, staging *stagingAttempt) (pendingAuth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[st]
	if !ok {
		return pendingAuth{}, false
	}
	if (p.staging == nil) != (staging == nil) {
		return pendingAuth{}, false
	}
	if staging != nil && (p.staging.binding.Session != staging.binding.Session || p.generation != staging.generation) {
		return pendingAuth{}, false
	}
	delete(m.pending, st)
	if !m.c.Now().Before(p.expires) || p.con != con || p.slot != slot {
		return pendingAuth{}, false
	}
	return p, true
}

// LocalFlow reports whether st is a pending, unexpired authorization for con and slot that the local operator
// began (verify.LocalFlows). It doesn't consume the state.
func (m *Manager) LocalFlow(con, slot, st string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[st]
	return ok && p.source == state.SourceLocal && p.con == con && p.slot == slotOf(slot) && m.c.Now().Before(p.expires)
}

// Pending reports how many authorizations wait for their callback (expired ones included until the next Begin).
func (m *Manager) Pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// Complete exchanges a code for the authorization st and commits the tokens to the connection's slot (identity
// probe, account pin and index). It answers oauth_state_unknown for a state it doesn't hold (unknown, expired,
// consumed, or for another connection or slot).
func (m *Manager) Complete(ctx context.Context, con, slot, st, code, iss string) (state.Committed, error) {
	return m.completeFlow(ctx, con, slot, st, code, iss, nil)
}

func (m *Manager) completeFlow(ctx context.Context, con, slot, st, code, iss string, staging *stagingAttempt) (state.Committed, error) {
	slot = slotOf(slot)
	p, ok := m.takeFlow(st, con, slot, staging)
	if !ok {
		return state.Committed{}, refusal(grant.RefusalOAuthStateUnknown, "")
	}
	if code == "" || len(code) > 4096 {
		if p.client != nil {
			clear(p.client.Secret)
		}
		return state.Committed{}, refusal(grant.RefusalRequestMismatch, "code")
	}
	if staging != nil {
		details, err := m.c.State.StagingDetails(staging.binding, staging.generation)
		if err != nil {
			return state.Committed{}, stagingError(err)
		}
		if details.Outcome.Status != "begun" {
			return state.Committed{}, refusal(grant.RefusalGenerationRetired, "")
		}
	}
	if err := m.c.State.SignInOpen(con, slot, p.generation); err != nil {
		if p.client != nil {
			clear(p.client.Secret)
		}
		return state.Committed{}, refusal(grantCode(err), "")
	}
	if m.c.Apps == nil && (p.client == nil || p.client.App) { // the host's app is taken by the client the person was asked about
		if id, ok, err := m.appClientID(p.rec, slot); err == nil && ok && id != p.clientID {
			// The person was asked about another client, and the code is that one's.
			return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the connection's OAuth app changed since the sign-in began: start again")
		}
	}
	if p.client != nil {
		// RFC 9207: the answer names the authorization server it came from; one that isn't the server this sign-in
		// discovered (a mix-up) is refused before the code goes anywhere.
		if (iss != "" && iss != p.issuer) || (iss == "" && p.issRequired) {
			clear(p.client.Secret)
			return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the authorization response's iss is not the MCP server's authorization server")
		}
		return m.completeMCP(ctx, p, code)
	}
	rec, mf, _, err := m.lookup(con, slot)
	if err != nil {
		return state.Committed{}, err
	}
	o, ok := oauthVariant(mf.Manifest, p.variant)
	if !ok {
		// The manifest changed between Begin and Complete and lost the variant: nothing to exchange the code for.
		return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the OAuth variant is gone from the manifest")
	}
	if !manifest.OAuthInFence(o, rec.Fence) {
		return state.Committed{}, refusal(grant.RefusalFenceViolation, "token url")
	}
	if !state.SameDestination(p.rec, rec) {
		return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the connection changed since the sign-in began: start again")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.redirect},
		"code_verifier": {p.verifier}}
	is, err := m.withApp(ctx, rec, slot, p.clientID, func(a app) (issued, error) {
		return m.tokenRequest(ctx, rec, o, mf.Manifest.Headers, a, form)
	})
	if _, refused := errors.AsType[*grant.Error](err); refused { // nothing was sent
		return state.Committed{}, err
	}
	if err != nil {
		if errors.Is(err, ErrFence) {
			return state.Committed{}, refusal(grant.RefusalFenceViolation, "token url")
		}
		if r := unreachable(err); r != nil {
			return state.Committed{}, r
		}
		return state.Committed{}, refusal(exchangeRefusal(err), "code exchange")
	}
	defer is.tokens.Clear()
	if staging != nil && o.AuthorizeParams["access_type"] == "offline" && len(is.tokens.Refresh) == 0 {
		// The manifest asked for access that can be renewed. Without it the account would stop working within the hour, and
		// nobody would have told the person. Services that are asked for no such thing may leave the refresh token out.
		return state.Committed{}, errRefreshRequired
	}
	kind := o
	if k, ok := oauthVariant(mf.Manifest, p.kind); ok {
		kind = k
	}
	// Slack accumulates earlier user grants; only a broker-enforced read ceiling can contain their write rights.
	readOnlySlack := staging != nil && mf.Manifest.ID == "slack" && p.kind == "oauth_user_read" && p.rec.Ceiling.Access == brokerlocal.AccessRead
	if extra := beyondVariant(mf.Manifest, kind, is.scopes); len(extra) > 0 && !readOnlySlack {
		// Slack adds every user scope an app and user were ever granted to each later user token, and another service may
		// too: a read-only variant can come back with write scopes. The token is not kept.
		return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the token holds scopes beyond the "+
			"variant ("+strings.Join(mf.Manifest.ShownScopes(extra), ", ")+"); revoke the app's access for this user at the service, then sign in again")
	}
	if o.RefreshRedirectURI {
		is.tokens.Redirect = p.redirect
	}
	is.tokens.IssuedHere = true
	secret, err := EncodeTokens(is.tokens)
	if err != nil {
		return state.Committed{}, refusal(grant.RefusalUpstreamError, "token answer")
	}
	defer clear(secret)
	// What the person agreed to stays bounded by what was asked for, also when the answer doesn't say what it granted.
	agreed := is.shownScopes(mf.Manifest, false, nil, is.grantedOr(p.scopes))
	scopes := agreed
	if staging != nil && mf.Manifest.ID == "slack" {
		// Slack's tokens can hold more than was asked for, so an answer without scopes leaves the granted ones unknown.
		scopes = is.shownScopes(mf.Manifest, false, nil, is.scopes)
	}
	commit := state.Commit{Connection: con, Slot: slot, Kind: store.KindOAuth2,
		App: &is.app, Consumer: p.consumer, Consent: p.agreed(is.app, agreed, ownScopes(mf.Manifest, nil)),
		Secret: secret, ExpiresAt: is.expires, Scopes: scopes, Variant: p.kind, Source: p.source,
		Destination: m.c.State.Destination(p.rec), Generation: p.generation}
	var res state.Committed
	if staging != nil {
		commit.ClientID = is.app.Client
		_, err = m.c.State.StageCredential(ctx, staging.binding, staging.generation, commit, is.secrets)
		if err != nil {
			return state.Committed{}, err
		}
	} else {
		res, err = m.c.State.CommitCredential(ctx, commit)
	}
	if err != nil {
		return state.Committed{}, commitRefusal(err)
	}
	if res.ClientID == "" {
		res.ClientID = is.app.Client
	}
	return res, nil
}

// Token endpoint error codes of a refused code exchange, by what the setup wizard tells the person to fix (06 OAuth
// apps: Errors the setup wizard explains). RFC 6749 5.2 names invalid_client, unauthorized_client and invalid_grant;
// GitHub answers incorrect_client_credentials, bad_verification_code and redirect_uri_mismatch, Slack (HTTP 200 with
// ok false) invalid_client_id, bad_client_secret, bad_redirect_uri, invalid_code, code_already_used and
// code_expired, and Google redirect_uri_mismatch for a code issued to another redirect URI.
var (
	clientRejected   = []string{"invalid_client", "unauthorized_client", "incorrect_client_credentials", "invalid_client_id", "bad_client_secret"}
	redirectMismatch = []string{"redirect_uri_mismatch", "bad_redirect_uri", "invalid_redirect_uri"}
	codeRejected     = []string{"invalid_grant", "bad_verification_code", "invalid_code", "code_already_used", "code_expired"}

	// knownErrors are the only codes of an answer that are kept (errorCode).
	knownErrors = slices.Concat(clientRejected, redirectMismatch, codeRejected,
		[]string{"invalid_request", "invalid_scope", "unsupported_grant_type"})
)

// exchangeRefusal maps a failed code exchange to its refusal code: the client, the redirect URI or the code when
// the token endpoint named the cause, a bare 401 as the client, anything else (an answer that was lost or
// makes no sense, an unknown code) upstream_error; a token endpoint that couldn't be reached is unreachable's. Only the code is kept; nothing the endpoint wrote reaches the caller.
func exchangeRefusal(err error) string {
	var re *refusedError
	if !errors.As(err, &re) {
		return grant.RefusalUpstreamError
	}
	switch {
	case slices.Contains(clientRejected, re.code) || re.status == http.StatusUnauthorized && re.code == "":
		return grant.RefusalOAuthClientRejected
	case slices.Contains(redirectMismatch, re.code):
		return grant.RefusalOAuthRedirectMismatch
	case slices.Contains(codeRejected, re.code):
		return grant.RefusalOAuthCodeRejected
	}
	return grant.RefusalUpstreamError
}

// agreed is the consent that a sign-in made with app ends with, nil when nobody knows for whom it was. granted is what the
// credential got, and mine is ownScopes. Complete refused an app that isn't the one the person was asked about; one that changed since then gets none.
func (p pendingAuth) agreed(app store.App, granted []string, mine func(string) bool) *store.Consent {
	if !p.consumer.Known() || p.clientID != app.Client {
		return nil
	}
	scopes := manifest.AgreedOf(p.scopes, granted, mine)
	return &store.Consent{Consumer: p.consumer, Scopes: scopes, NoScopes: brokerlocal.NoScopes(scopes), Generation: p.consent}
}

// ownScopes says of a scope that nobody asked for whether it is this sign-in's all the same. A service may remember what was
// granted to an app for a person, by whatever connection: that of another consumer must not come to this one. cl is the client
// of an MCP server's own sign-in, else nil.
//   - Nobody else signed in with a client that was registered for this sign-in.
//   - At an app that sign-ins share, nobody can have agreed through kelso to a scope that the manifest doesn't name, unless
//     an MCP server of the connector uses that app too: a sign-in there may ask for any scope that the server lists.
//   - What others asked an MCP server for with the shared app isn't known.
func ownScopes(m manifest.Manifest, cl *Client) func(scope string) bool {
	return func(scope string) bool {
		if cl != nil {
			return !cl.App
		}
		return !m.KnowsScope(scope) && !slices.ContainsFunc(m.MCP, func(s manifest.MCP) bool { return s.Client == manifest.MCPClientApp })
	}
}

// commitRefusal is the refusal of a sign-in that state refused. Of the reasons only the one for another consumer is passed
// on: others are for the operator on the host.
func commitRefusal(err error) error {
	var ce *state.ChangeError
	if errors.Is(err, state.ErrOtherConsumer) && errors.As(err, &ce) {
		return refusal(ce.Code, ce.Reason)
	}
	return refusal(grantCode(err), "")
}

// grantCode maps a state.CommitCredential error to the refusal code an ExecResult carries.
func grantCode(err error) string {
	switch c := state.Code(err); c {
	case brokerlocal.CodeAccountMismatch:
		return grant.RefusalAccountMismatch
	case brokerlocal.CodeAccountPinnedElsewhere:
		return grant.RefusalAccountPinnedElsewhere
	case brokerlocal.CodeAccountProbeFailed, brokerlocal.CodeEndpointUnreachable:
		// After the exchange an unreachable server is a failed probe: the service answered the sign-in, the account is
		// what couldn't be checked.
		return grant.RefusalAccountProbeFailed
	case brokerlocal.CodeAppSecretLocalOnly, brokerlocal.CodeCeilingLocked:
		return grant.RefusalLocalOnly
	case grant.RefusalConnectionUnknown, grant.RefusalStoreUnavailable, grant.RefusalChangeRequired,
		grant.RefusalRequestMismatch, grant.RefusalCredentialMoved, grant.RefusalGenerationRetired:
		return c
	}
	return grant.RefusalStoreUnavailable
}

// lookup returns the record, its manifest and the OAuth 2 variant for an authorization into slot.
func (m *Manager) lookup(con, slot string) (brokerlocal.ConnectionRecord, *state.Manifest, *manifest.OAuth, error) {
	rec, mf, err := m.record(con, slot)
	if err != nil {
		return rec, nil, nil, err
	}
	o, err := variantOAuth(mf.Manifest)
	if err != nil {
		return rec, nil, nil, refusal(grant.RefusalRequestMismatch, "connector has no OAuth")
	}
	return rec, mf, o, nil
}

// appClientID returns the client id for a sign-in into slot, without opening the secret. It refuses an app whose
// secret the exchange couldn't use (app), before the person is sent anywhere.
func (m *Manager) appClientID(rec brokerlocal.ConnectionRecord, slot string) (string, bool, error) {
	if m.c.Apps != nil {
		app, err := m.c.Apps.ForSignIn(rec.Connector)
		switch {
		case rec.AppSlot(slot) != brokerlocal.SlotApp || errors.Is(err, store.ErrNotFound):
			return "", false, nil
		case err != nil:
			return "", false, refusal(grant.RefusalStoreUnavailable, "")
		}
		if err = appServers(rec, app); err != nil {
			m.c.Apps.NoUse(rec.Connector, app.ClientID, grant.RefusalCredentialMoved)
		}
		return app.ClientID, true, err
	}
	var app store.CredentialMeta
	_ = m.c.State.Store().View(func(tx *store.Tx) error {
		if meta, ok, err := tx.CredentialMeta(rec.ID, rec.AppSlot(slot)); err == nil && ok && meta.Kind == store.KindApp {
			app = meta
		}
		return nil
	})
	if app.ClientID == "" {
		return "", false, nil
	}
	return app.ClientID, true, appServers(rec, app)
}

// appServers refuses the app's secret at a token endpoint it wasn't entered for. It goes to no file host.
func appServers(rec brokerlocal.ConnectionRecord, app store.CredentialMeta) error {
	if err := state.CheckServers(manifest.Manifest{}, rec, app); err != nil {
		return refusal(grant.RefusalCredentialMoved, err.Error())
	}
	return nil
}

// app opens the app credential for the sign-in in slot. Only a confidential client (with a secret) is accepted.
func (m *Manager) app(ctx context.Context, rec brokerlocal.ConnectionRecord, slot string) (app, error) {
	c, err := m.c.State.Store().Credential(ctx, rec.ID, rec.AppSlot(slot))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return app{}, refusal(grant.RefusalChangeRequired, "no OAuth app in the "+rec.AppSlot(slot)+" slot")
	case err != nil:
		return app{}, refusal(grant.RefusalStoreUnavailable, "")
	case c.Kind != store.KindApp || c.ClientID == "" || c.Secret.Empty():
		c.Secret.Clear()
		return app{}, refusal(grant.RefusalChangeRequired, "the "+rec.AppSlot(slot)+" slot holds no confidential client")
	}
	if err := appServers(rec, c.Meta()); err != nil {
		c.Secret.Clear()
		return app{}, err
	}
	return app{id: c.ClientID, cred: c}, nil
}

// ExecCredential runs a credential action that passed steps 1–9 (verify.Credentials): oauth.begin and
// oauth.complete here, every other op in state.State.
func (m *Manager) ExecCredential(ctx context.Context, g grant.Grant, a *brokerv1.CredentialAction) (*brokerv1.CredentialResult, error) {
	switch a.GetOp() {
	case state.OpOAuthBegin:
		b, err := m.begin(ctx, g.Con, a.GetSlot(), a.GetScopes(), a.GetVariant(), state.SourceTunnel, g.Act.Consumer)
		if err != nil {
			return nil, err
		}
		return &brokerv1.CredentialResult{AuthorizeUrl: b.AuthorizeURL, State: b.State, ClientId: b.ClientID,
			Scopes: b.Scopes, Variant: b.Variant, Generation: b.Generation}, nil
	case state.OpOAuthComplete:
		c, err := m.Complete(ctx, g.Con, a.GetSlot(), a.GetOauthState(), a.GetOauthCode(), a.GetOauthIss())
		if err != nil {
			return nil, err
		}
		return m.c.State.Result(g.Con, c), nil
	default:
		return m.c.State.ExecCredential(ctx, g, a)
	}
}

func slotOf(s string) string {
	if s == "" {
		return brokerlocal.SlotDefault
	}
	return s
}

// random returns n random bytes, base64url without padding.
func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}
