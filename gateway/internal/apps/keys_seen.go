package apps

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// The app's key sets in the audit log (docs/design/35-client-approvals.md, Audit). A decision a client app makes is
// signed with a key of the app's registered set, and its approval.decided entry records that key; an offline verifier
// ties the key to the app only through the log, so every set the app is registered with, changed to or serves at its
// JWKS URL is logged (app.keys_seen: kid, thumbprint and public JWK of each key) before anything signed with it is
// accepted. oauth_clients.keys_logged holds the digest of the last set logged, so a set is logged once, not at every
// fetch; each instance also remembers the sets it saw logged.

// errKeysMoved: the app's JWKS URL changed while a set fetched from the old one was in use.
var errKeysMoved = errors.New("apps: the app's key source changed")

// keysDigest is the digest keys_logged stores for a set: SHA-256 over each key's kid and thumbprint, in kid order.
func keysDigest(keys []tokens.PublicClientKey) string {
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k.Kid))
		h.Write([]byte{0})
		h.Write([]byte(k.JKT))
		h.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// logKeys appends app.keys_seen for keys in q's transaction unless they are the set a holds as logged; a is the app's
// row as q's transaction holds it locked (or just inserted). url is the JWKS URL the set came from, "" for inline
// keys. It returns the set's digest.
func (r *Registry) logKeys(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, a row, url string, keys tokens.ClientKeys) (string, error) {
	pub := keys.Public()
	digest := keysDigest(pub)
	if a.Client.KeysLogged != nil && *a.Client.KeysLogged == digest {
		return digest, nil
	}
	set := make([]map[string]any, len(pub))
	for i, k := range pub {
		set[i] = map[string]any{"kid": k.Kid, "jkt": k.JKT, "jwk": k.JWK}
	}
	f := map[string]any{"app": a.App.ID, "client_id": a.App.ClientID, "source": "jwks", "keys": set}
	if url != "" {
		f["source"], f["jwks_url"] = "jwks_url", url
	}
	if err := r.audit(ctx, q, wsp, core.AuditAdmin, core.EventAppKeysSeen, f); err != nil {
		return "", err
	}
	if err := q.AppSetKeysLogged(ctx, &digest, string(wsp), a.App.ID); err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	return digest, nil
}

// keysSeen makes sure a set the app's JWKS URL served is logged before it is used: at once when this instance saw it
// logged, otherwise in a transaction that locks the app's row. errKeysMoved when the app's URL is no longer url.
func (r *Registry) keysSeen(ctx context.Context, wsp core.WorkspaceID, app core.AppID, url string, keys tokens.ClientKeys) error {
	k := cacheKey{wsp: wsp, app: app, url: url}
	if r.keys.logged(k, keysDigest(keys.Public())) {
		return nil
	}
	var digest string
	err := r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		a, err := get(ctx, q, wsp, app, lockUpdate)
		if err != nil {
			return err
		}
		if a.Client.JwksUrl == nil || *a.Client.JwksUrl != url {
			return errKeysMoved
		}
		digest, err = r.logKeys(ctx, q, wsp, a, url, keys)
		return err
	})
	if err != nil {
		return err
	}
	r.keys.setLogged(k, digest)
	return nil
}

// RecordManagedDecisionKeys logs the managing app's act set in its workspace before accepting a decision. It does
// not change the local authentication keys: those remain on the identity side and are checked without a cache.
func (r *Registry) RecordManagedDecisionKeys(ctx context.Context, wsp core.WorkspaceID, app core.AppID, keys tokens.ClientKeys) error {
	return r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		side, err := q.GetManagedSide(ctx, string(wsp))
		if err != nil {
			return core.CheckUnavailable(err)
		}
		if side.Manager != string(app) {
			return core.CheckUnavailable(nil)
		}
		a, err := get(ctx, q, wsp, app, lockUpdate)
		if err != nil {
			return err
		}
		_, err = r.logKeys(ctx, q, wsp, a, "", keys)
		return err
	})
}
