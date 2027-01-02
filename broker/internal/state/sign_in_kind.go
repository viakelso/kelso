package state

import (
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// signedInToRead reports whether a managed workspace's connection is signed in to in a way that only reads. The person agreed to
// no more, whatever the token can do and the connection's ceiling, which outlives the sign-in, allows. Elsewhere the operator chose
// the sign-in, and a token is used for what it can do.
func (s *State) signedInToRead(tx *store.Tx, rec brokerlocal.ConnectionRecord) (bool, error) {
	if !s.st.TakesOrders() { // also in a pool, whose ordinary workspaces choose for themselves
		return false, nil
	}
	c, ok, err := tx.CredentialMeta(rec.ID, brokerlocal.SlotDefault)
	if err != nil || !ok || c.Kind != store.KindOAuth2 {
		return false, err
	}
	kind := c.Variant
	if m, known := s.ms.Get(rec.Connector, rec.Major); known {
		kind = SignInKind(m.Manifest, c)
	}
	return manifest.OnlyReads(kind), nil
}

// SignInKind is the manifest's OAuth variant that the stored credential c signed in with: the recorded one, else, for a
// sign-in from before it was recorded, the one its scopes name, or the only one there is. "" when it can't tell and for a
// credential that is no sign-in of the connector's own.
func SignInKind(m manifest.Manifest, c store.CredentialMeta) string {
	kinds := m.OAuthKinds()
	switch {
	case c.Kind != store.KindOAuth2 || ownMCPSlot(m, c.Slot):
		return ""
	case slices.Contains(kinds, c.Variant):
		return c.Variant
	case len(kinds) == 1:
		return kinds[0]
	}
	return m.SignInKind(c.Scopes)
}
