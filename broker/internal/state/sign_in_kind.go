package state

import (
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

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
