package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Refresh errors. None carries a token.
var (
	// ErrNoRefresh: the credential can't be renewed (no refresh token, or not an OAuth credential).
	ErrNoRefresh = errors.New("oauth: the credential has no refresh token")
	// ErrCommit: the server issued new tokens but they could not be stored yet. They are kept in memory and stored
	// first on the next call; the spent refresh token is never sent again.
	ErrCommit = errors.New("oauth: renewed tokens could not be stored yet")
	// ErrStore: the stored credential could not be read.
	ErrStore = errors.New("oauth: credential store unavailable")
)

// flight serialises the renewals of one credential (single-flight) and remembers what a failed renewal left.
type flight struct {
	mu sync.Mutex
	// pending holds renewed tokens whose commit failed, to be committed on top of the credential they were
	// renewed from (version pendingBase, fingerprint pendingOf).
	pending     *store.Credential
	pendingBase uint32
	pendingOf   [32]byte
	// refused records that the server refused the refresh token of the credential with fingerprint refusedCred (with
	// refusedErr): it is not posted again until the credential changes (a new sign-in or credential), or, when the
	// server refused the client (oauth_client_rejected), until the app slot changes (refusedApp, its fingerprint): the
	// health's fix for that is the app's current secret, and the refresh token may still be good. A version would not
	// do: an emptied slot counts from 1 again.
	refused     bool
	refusedCred [32]byte
	refusedErr  error
	refusedApp  [32]byte
	// lost counts the renewals in a row of the credential with fingerprint lostCred whose answers were lost; the next
	// one is not posted before retryAt.
	lost     int
	lostCred [32]byte
	retryAt  time.Time
}

// loseAnswer records at now that the answer to a renewal of the credential with fingerprint cred was lost.
func (f *flight) loseAnswer(cred [32]byte, now time.Time) {
	if f.lostCred != cred {
		f.lost, f.lostCred = 0, cred
	}
	f.lost++
	f.retryAt = now
	if f.lost > 1 { // the first retry needs no wait
		wait := RetryMin
		for i := 2; i < f.lost && wait < RetryMax; i++ {
			wait *= 2
		}
		f.retryAt = now.Add(min(wait, RetryMax))
	}
}

// appFingerprint is the fingerprint of the app that the sign-in cur uses (zero when there is none or it can't be read).
func (m *Manager) appFingerprint(con, slot string, cur store.Credential) [32]byte {
	var fp [32]byte
	_ = m.c.State.Store().View(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		if m.c.Apps != nil {
			if meta, err := m.c.Apps.App(rec.Connector, clientOf(cur)); err == nil {
				fp = meta.Fingerprint
			}
			return nil
		}
		if meta, ok, err := tx.CredentialMeta(con, rec.AppSlot(slot)); err == nil && ok {
			fp = meta.Fingerprint
		}
		return nil
	})
	return fp
}

// clientOf is the client id of the app that a sign-in was made with, "" when that isn't recorded.
func clientOf(c store.Credential) string {
	if c.App == nil {
		return ""
	}
	return c.App.Client
}

// stillRefused reports whether the refusal f remembers holds for the credential cur: the same refresh token, and for a
// refusal of the client, the same app credential.
func (m *Manager) stillRefused(f *flight, con, slot string, cur store.Credential) bool {
	if !f.refused || f.refusedCred != cur.Fingerprint {
		return false
	}
	var rr *state.RenewRefused
	if errors.As(f.refusedErr, &rr) && rr.Code == grant.RefusalOAuthClientRejected {
		return m.appFingerprint(con, slot, cur) == f.refusedApp
	}
	return true
}

// refreshRefusal is the refusal code of a refresh the token endpoint refused: the client when it named the client
// (the app's secret was reset or deleted) or answered a bare 401, else the refresh token (invalid_grant: expired or
// revoked; Google's refresh tokens expire after 7 days while the app's publishing status is Testing).
func refreshRefusal(err error) string {
	if exchangeRefusal(err) == grant.RefusalOAuthClientRejected {
		return grant.RefusalOAuthClientRejected
	}
	return grant.RefusalOAuthRefreshRejected
}

func (m *Manager) flight(con, slot string) *flight {
	f, _ := m.flights.LoadOrStore(con+"\x00"+slot, &flight{})
	return f.(*flight) //nolint:forcetypeassert // only *flight is stored
}

// Forget drops the renewed tokens and the refusal in memory whose credential is gone (Refresh). It keeps those of a stored
// one: the service may have spent the refresh token that is stored, and a refused one isn't sent again. It doesn't wait for
// a renewal under way, whose tokens go when it ends.
func (m *Manager) Forget(con string) {
	m.flights.Range(func(k, v any) bool {
		c, slot, _ := strings.Cut(k.(string), "\x00") //nolint:forcetypeassert // flight stores only these
		if c != con {
			return true
		}
		f := v.(*flight) //nolint:forcetypeassert // flight stores only these
		if f.mu.TryLock() {
			m.dropGone(f, con, slot)
			f.mu.Unlock()
			return true
		}
		go func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			m.dropGone(f, con, slot)
		}()
		return true
	})
}

// dropGone drops f's renewed tokens and refusal if their credential isn't stored any more. Callers hold f.mu.
func (m *Manager) dropGone(f *flight, con, slot string) {
	if f.pending == nil && !f.refused {
		return
	}
	known, now := false, [32]byte{} // the store may not be able to tell
	_ = m.c.State.Store().View(func(tx *store.Tx) error {
		meta, ok, err := tx.CredentialMeta(con, slot)
		if err == nil {
			known = true
			if ok {
				now = meta.Fingerprint
			}
		}
		return err
	})
	if known && f.pending != nil && f.pendingOf != now {
		f.pending.Secret.Clear()
		f.pending = nil
	}
	if known && f.refusedCred != now {
		f.refused, f.refusedErr = false, nil
	}
}

// Prepare returns the credential of a slot ready to inject: an OAuth credential that expires within RefreshSkew is
// renewed first, and renewed tokens that are still waiting to be stored are stored first. One whose renewal the server
// refused is refused, whether it names an expiry or not: a token without one is renewed only after the service refused
// it, so it is of no more use. Any other credential is returned as stored. The caller clears the returned secret.
func (m *Manager) Prepare(ctx context.Context, con, slot string) (store.Credential, error) {
	cur, err := m.c.State.Store().Credential(ctx, con, slot)
	if err != nil {
		return store.Credential{}, err
	}
	if cur.Kind != store.KindOAuth2 {
		return cur, nil
	}
	f := m.flight(con, slot)
	f.mu.Lock()
	waiting, refused := f.pending != nil, m.stillRefused(f, con, slot, cur)
	f.mu.Unlock()
	if !waiting && !refused && !m.expiring(cur) {
		return cur, nil
	}
	seen := cur.Version
	cur.Secret.Clear()
	return m.Refresh(ctx, con, slot, seen)
}

// expiring reports whether an OAuth credential expires within RefreshSkew and can be renewed. Tokens without an
// expiry are never renewed early.
func (m *Manager) expiring(c store.Credential) bool {
	if c.ExpiresAt.IsZero() || m.c.Now().Add(RefreshSkew).Before(c.ExpiresAt) {
		return false
	}
	t, err := DecodeTokens(c.SecretUnsent())
	if err != nil {
		return false
	}
	defer t.Clear()
	return len(t.Refresh) > 0
}

// Refresh renews the access token of a slot whose stored version is still seen (the version the caller used and
// found stale), and returns the credential to use: the renewed one, or the stored one when another caller (or the
// owner) changed it since. Concurrent calls for one credential renew once. The renewed tokens are committed and read
// back before they are returned (commit-before-use). If the server refuses, that refresh token is not sent again.
// If the answer is lost, nobody can tell whether the server spent the token, so later calls send it again: one at a
// time, the first at once and the next ones after a wait (RetryMin to RetryMax). A server that did spend it refuses.
func (m *Manager) Refresh(ctx context.Context, con, slot string, seen uint32) (store.Credential, error) {
	f := m.flight(con, slot)
	f.mu.Lock()
	defer f.mu.Unlock()
	st := m.c.State.Store()
	cur, err := st.Credential(ctx, con, slot)
	if err != nil {
		return store.Credential{}, ErrStore
	}
	if f.pending != nil {
		if f.pendingOf == cur.Fingerprint {
			got, err := st.CommitRenewed(ctx, *f.pending, f.pendingBase, f.pendingOf)
			switch {
			case err == nil:
				f.pending.Secret.Clear()
				f.pending = nil
				cur.Secret.Clear()
				return got, nil
			case !errors.Is(err, store.ErrVersionConflict):
				cur.Secret.Clear()
				return store.Credential{}, ErrCommit
			}
			// Someone else stored a credential meanwhile: theirs wins.
			cur, err = st.Credential(ctx, con, slot)
			if err != nil {
				return store.Credential{}, ErrStore
			}
		}
		f.pending.Secret.Clear()
		f.pending = nil
	}
	if cur.Version != seen {
		return cur, nil
	}
	if cur.Kind != store.KindOAuth2 {
		cur.Secret.Clear()
		return store.Credential{}, ErrNoRefresh
	}
	if m.stillRefused(f, con, slot, cur) {
		cur.Secret.Clear()
		return store.Credential{}, f.refusedErr
	}
	if f.lost > 0 && f.lostCred == cur.Fingerprint && m.c.Now().Before(f.retryAt) {
		cur.Secret.Clear()
		return store.Credential{}, ErrTransport
	}
	old, err := DecodeTokens(cur.SecretUnsent())
	cur.Secret.Clear()
	if err != nil {
		return store.Credential{}, ErrStore
	}
	defer old.Clear()
	if len(old.Refresh) == 0 {
		return store.Credential{}, ErrNoRefresh
	}
	appFP := m.appFingerprint(con, slot, cur) // before the app is read: a later change of it lifts a refusal of the client
	is, mf, err := m.renew(ctx, con, slot, clientOf(cur), old)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			rr := &state.RenewRefused{Code: refreshRefusal(err), Err: err}
			f.refused, f.refusedCred, f.refusedErr, f.refusedApp = true, cur.Fingerprint, rr, appFP
			f.lost = 0
			err = rr
		} else if m.c.Apps != nil && grant.RefusalCode(err) == grant.RefusalChangeRequired {
			// The host took the app away. It may give it back, so this isn't remembered.
			err = &state.RenewRefused{Code: grant.RefusalOAuthClientRejected, Err: err}
		} else if errors.Is(err, ErrTransport) {
			f.loseAnswer(cur.Fingerprint, m.c.Now())
		}
		return store.Credential{}, err
	}
	f.lost = 0
	next := is.tokens
	if len(next.Refresh) == 0 { // the server keeps the refresh token (Google)
		next.Refresh = append([]byte(nil), old.Refresh...)
	}
	next.Redirect = old.Redirect
	is.secrets = append(is.secrets, string(old.Access))
	scopes := is.shownScopes(mf.Manifest, old.Client != nil, nil, is.grantedOr(cur.Scopes))
	if old.Client != nil {
		c := *old.Client
		c.Secret = slices.Clone(c.Secret)
		next.Client = &c
	}
	secret, err := EncodeTokens(next)
	next.Clear()
	if err != nil {
		return store.Credential{}, ErrRefused
	}
	nc := store.Credential{Identity: cur.Identity, Connection: con, Slot: slot, Kind: store.KindOAuth2, Secret: store.NewSecret(secret), ExpiresAt: is.expires,
		Scopes: scopes, ClientID: cur.ClientID, Variant: cur.Variant, Generation: cur.Generation}
	nc.App, nc.Consents = renewedApp(cur, is.app)
	nc.Consents = renewedScopes(nc.Consents, scopes, ownScopes(mf.Manifest, old.Client))
	got, err := st.CommitRenewed(ctx, nc, cur.Version, cur.Fingerprint)
	switch {
	case err == nil:
		clear(secret)
		return got, nil
	case errors.Is(err, store.ErrVersionConflict):
		// Another process (or the owner) stored a credential while we renewed: use it. Our renewal is dropped; the
		// provider may have rotated the refresh token we used, which the stored credential no longer holds anyway.
		clear(secret)
		got, err := st.Credential(ctx, con, slot)
		if err != nil {
			return store.Credential{}, ErrStore
		}
		return got, nil
	default:
		f.pending, f.pendingBase, f.pendingOf = &nc, cur.Version, cur.Fingerprint
		return store.Credential{}, ErrCommit
	}
}

// renewedApp returns the app and the consents of a renewed credential. The app is the one the renewal used, so a credential
// from before this was recorded gets its app here. A renewal ends no consent, unless it shows another app than the one the
// person agreed to.
func renewedApp(cur store.Credential, used store.App) (*store.App, []store.Consent) {
	if cur.App == nil || cur.App.Client != used.Client {
		return &used, nil
	}
	if used.ID == "" {
		used.ID = cur.App.ID
	}
	if cur.App.ID != "" && cur.App.ID != used.ID {
		return &used, nil
	}
	return &used, cur.Consents
}

// renewedScopes adds to each consent the scopes that a renewal names and the sign-in would have brought it (ownScopes): a
// service may name them only then. It takes none away.
func renewedScopes(of []store.Consent, granted []string, mine func(string) bool) []store.Consent {
	of = slices.Clone(of)
	for i, e := range of {
		had := brokerlocal.ScopesOf(e.Scopes, e.NoScopes)
		all := manifest.AgreedOf(had, granted, mine)
		for _, s := range had {
			if granted != nil && !slices.Contains(all, s) {
				all = append(all, s)
			}
		}
		if all != nil {
			of[i].Scopes, of[i].NoScopes = all, brokerlocal.NoScopes(all)
		}
	}
	return of
}

// renew posts the refresh: an MCP server's own sign-in with its own client at its own endpoint (mcp.go), any other
// with the manifest's variant and the app slot's client, or the host's app with that client id. It returns the manifest it used: once the service answered, the
// connection may be disabled, and the new token is stored with its scopes all the same.
func (m *Manager) renew(ctx context.Context, con, slot, client string, old Tokens) (issued, *state.Manifest, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(old.Refresh)}}
	if cl := old.Client; cl != nil {
		rec, mf, err := m.record(con, slot)
		if err != nil {
			return issued{}, nil, err
		}
		if cl.Resource != "" {
			form.Set("resource", cl.Resource)
		}
		is, err := m.clientRequest(ctx, rec, slot, *cl, form, identity{})
		return is, mf, err
	}
	rec, mf, o, err := m.lookup(con, slot)
	if err != nil {
		return issued{}, nil, err
	}
	if o.RefreshRedirectURI && old.Redirect != "" {
		form.Set("redirect_uri", old.Redirect)
	}
	is, err := m.withApp(ctx, rec, slot, client, func(a app) (issued, error) {
		return m.tokenRequest(ctx, rec, o, mf.Manifest.Headers, a, form)
	})
	return is, mf, err
}
