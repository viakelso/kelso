package oauth

import (
	"strings"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// presentKind is the variant that a sign-in without a named one runs, or "" to leave it to chooseVariant. Signing in again
// keeps the kind the stored sign-in has: the first one may ask for more, such as writes after a read-only sign-in. When
// that kind isn't known, the caller has to name one. A slot that no sign-in filled has no kind to keep, and scopes the
// present kind doesn't have are a choice of another.
func (m *Manager) presentKind(mf manifest.Manifest, con, slot string, scopes []string) (string, error) {
	var c store.CredentialMeta
	stored := false
	if err := m.c.State.Store().View(func(tx *store.Tx) (err error) {
		c, stored, err = tx.CredentialMeta(con, slot)
		return err
	}); err != nil {
		return "", refusal(grant.RefusalStoreUnavailable, "")
	}
	if !stored || c.Kind != store.KindOAuth2 {
		return "", nil
	}
	kind := state.SignInKind(mf, c)
	if len(scopes) > 0 {
		if o, ok := oauthVariant(mf, kind); ok {
			if _, has := manifest.AskedScopes(o.Scopes, scopes); has {
				return kind, nil
			}
		}
		return "", nil
	}
	if kind == "" {
		return "", refusal(grant.RefusalRequestMismatch, "which kind of sign-in this connection has now isn't known: name the "+
			"one to sign in with (--variant): "+strings.Join(mf.OAuthKinds(), ", "))
	}
	return kind, nil
}

// kindAgain is the variant for signing in again to con when nobody named one: the one it is signed in with now. Without a known one
// it refuses, because the manifest's first may ask for more than the person agreed to. presentKind can't tell that: the connection
// proposed for a staged sign-in has no credential.
func (m *Manager) kindAgain(con, slot string) (string, error) {
	_, mf, err := m.record(con, slot)
	if err != nil {
		return "", err
	}
	kind, err := m.presentKind(mf.Manifest, con, slot, nil)
	if err == nil && kind == "" {
		err = refusal(grant.RefusalRequestMismatch, "which kind of sign-in this connection has now isn't known")
	}
	return kind, err
}

// recordedKind is the variant to record for a sign-in that ran variant and asked for scopes: another one when these are
// exactly its scopes, so that a full kind asked only to read counts as the read-only kind when it is repeated.
func recordedKind(mf manifest.Manifest, variant string, scopes []string) string {
	o, ok := oauthVariant(mf, variant)
	other := mf.SignInKind(scopes)
	if p, known := oauthVariant(mf, other); ok && known && sameToken(o, p) {
		return other
	}
	return variant
}

// sameToken reports whether two variants ask for their scopes the same way and keep the same token of the answer.
func sameToken(a, b *manifest.OAuth) bool {
	return scopeParam(a) == scopeParam(b) && a.TokenAt == b.TokenAt
}
