package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"sync"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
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
	// pending holds renewed tokens whose commit failed, to be committed on top of version pendingBase.
	pending     *store.Credential
	pendingBase uint32
	// refused records that the server refused the refresh token of version refusedVersion (with refusedErr): it is
	// not posted again until the credential changes (a new sign-in or credential), or, when the server refused the
	// client (oauth_client_rejected), until the app slot changes (refusedApp, its fingerprint): the health's fix for
	// that is the app's current secret, and the refresh token may still be good.
	refused        bool
	refusedVersion uint32
	refusedErr     error
	refusedApp     [32]byte
}

// appFingerprint is the fingerprint of the connection's app slot (zero when it holds none or can't be read).
func (m *Manager) appFingerprint(con string) [32]byte {
	var fp [32]byte
	_ = m.c.State.Store().View(func(tx *store.Tx) error {
		if meta, ok, err := tx.CredentialMeta(con, brokerlocal.SlotApp); err == nil && ok {
			fp = meta.Fingerprint
		}
		return nil
	})
	return fp
}

// stillRefused reports whether the refusal f remembers holds for credential version v: the same refresh token, and
// for a refusal of the client, the same app credential.
func (m *Manager) stillRefused(f *flight, con string, v uint32) bool {
	if !f.refused || f.refusedVersion != v {
		return false
	}
	var rr *state.RenewRefused
	if errors.As(f.refusedErr, &rr) && rr.Code == grant.RefusalOAuthClientRejected {
		return m.appFingerprint(con) == f.refusedApp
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

// Prepare returns the credential of a slot ready to inject: an OAuth credential that expires within RefreshSkew is
// renewed first, and renewed tokens that are still waiting to be stored are stored first. Any other credential is
// returned as stored. The caller clears the returned secret.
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
	waiting := f.pending != nil
	f.mu.Unlock()
	if !waiting && !m.expiring(cur) {
		return cur, nil
	}
	seen := cur.Version
	clear(cur.Secret)
	return m.Refresh(ctx, con, slot, seen)
}

// expiring reports whether an OAuth credential expires within RefreshSkew and can be renewed. Tokens without an
// expiry are never renewed early.
func (m *Manager) expiring(c store.Credential) bool {
	if c.ExpiresAt.IsZero() || m.c.Now().Add(RefreshSkew).Before(c.ExpiresAt) {
		return false
	}
	t, err := DecodeTokens(c.Secret)
	if err != nil {
		return false
	}
	defer t.Clear()
	return len(t.Refresh) > 0
}

// Refresh renews the access token of a slot whose stored version is still seen (the version the caller used and
// found stale), and returns the credential to use: the renewed one, or the stored one when another caller (or the
// owner) changed it since. Concurrent calls for one credential renew once. The renewed tokens are committed and read
// back before they are returned (commit-before-use). If the server refuses, the refresh token of that version is
// not sent again; a lost answer is not retried.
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
		if f.pendingBase == cur.Version {
			got, err := st.CommitRotated(ctx, *f.pending, f.pendingBase)
			switch {
			case err == nil:
				clear(f.pending.Secret)
				f.pending = nil
				clear(cur.Secret)
				return got, nil
			case !errors.Is(err, store.ErrVersionConflict):
				clear(cur.Secret)
				return store.Credential{}, ErrCommit
			}
			// Someone else stored a credential meanwhile: theirs wins.
			cur, err = st.Credential(ctx, con, slot)
			if err != nil {
				return store.Credential{}, ErrStore
			}
		}
		clear(f.pending.Secret)
		f.pending = nil
	}
	if cur.Version != seen {
		return cur, nil
	}
	if cur.Kind != store.KindOAuth2 {
		clear(cur.Secret)
		return store.Credential{}, ErrNoRefresh
	}
	if m.stillRefused(f, con, cur.Version) {
		clear(cur.Secret)
		return store.Credential{}, f.refusedErr
	}
	old, err := DecodeTokens(cur.Secret)
	clear(cur.Secret)
	if err != nil {
		return store.Credential{}, ErrStore
	}
	defer old.Clear()
	if len(old.Refresh) == 0 {
		return store.Credential{}, ErrNoRefresh
	}
	appFP := m.appFingerprint(con) // before the app is read: a later change of it lifts a refusal of the client
	is, err := m.renew(ctx, con, slot, old)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			rr := &state.RenewRefused{Code: refreshRefusal(err), Err: err}
			f.refused, f.refusedVersion, f.refusedErr, f.refusedApp = true, cur.Version, rr, appFP
			err = rr
		}
		return store.Credential{}, err
	}
	next := is.tokens
	if len(next.Refresh) == 0 { // the server keeps the refresh token (Google)
		next.Refresh = append([]byte(nil), old.Refresh...)
	}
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
	scopes := is.scopes
	if scopes == nil {
		scopes = cur.Scopes
	}
	nc := store.Credential{Connection: con, Slot: slot, Kind: store.KindOAuth2, Secret: secret, ExpiresAt: is.expires,
		Scopes: scopes, ClientID: cur.ClientID}
	got, err := st.CommitRotated(ctx, nc, cur.Version)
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
		f.pending, f.pendingBase = &nc, cur.Version
		return store.Credential{}, ErrCommit
	}
}

// renew posts the refresh: an MCP server's own sign-in with its own client at its own endpoint (mcp.go), any other
// with the manifest's variant and the app slot's client.
func (m *Manager) renew(ctx context.Context, con, slot string, old Tokens) (issued, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(old.Refresh)}}
	if cl := old.Client; cl != nil {
		rec, _, err := m.record(con, slot)
		if err != nil {
			return issued{}, err
		}
		if cl.Resource != "" {
			form.Set("resource", cl.Resource)
		}
		return m.clientRequest(ctx, rec, slot, *cl, form, identity{})
	}
	rec, _, o, err := m.lookup(con, slot)
	if err != nil {
		return issued{}, err
	}
	a, err := m.app(ctx, con)
	if err != nil {
		return issued{}, err
	}
	defer clear(a.secret)
	return m.tokenRequest(ctx, rec, o, a, form)
}
