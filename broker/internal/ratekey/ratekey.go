// Package ratekey says which connections share a service's rate limit (39 Budget).
package ratekey

import (
	"context"
	"sync"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Key names the limits a connection draws on. Its parts are empty when it shares nothing.
type Key struct {
	// Limit is the limit itself: the connections with the same one share a budget for polls and background work, and their
	// calls count in it.
	Limit string
	// Place is the place an app's limit is counted in, whichever app it is. Background work of connections whose app isn't
	// known shares one half there.
	Place string
}

// Keys finds the keys of connections. It is safe for concurrent use.
type Keys struct {
	st *state.State

	mu   sync.Mutex
	apps map[string]signIn // connection → the app its credential was made with
	told map[string]named  // connection → the app its stream named
}

type signIn struct {
	fingerprint [32]byte
	app         string
}

// named is the app a stream named, and the credential the connection had then.
type named struct {
	kind        string
	fingerprint [32]byte
	app         string
}

// New returns the keys of st's connections.
func New(st *state.State) *Keys {
	return &Keys{st: st, apps: map[string]signIn{}, told: map[string]named{}}
}

// StreamApp notes the app that a connection's stream named. It holds until the connection gets another credential.
func (k *Keys) StreamApp(con, app string) {
	meta, _ := k.credential(con)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.told[con] = named{kind: meta.Kind, fingerprint: meta.Fingerprint, app: app}
}

func (k *Keys) credential(con string) (store.CredentialMeta, bool) {
	var meta store.CredentialMeta
	var ok bool
	if err := k.st.Store().View(func(tx *store.Tx) (err error) {
		meta, ok, err = tx.CredentialMeta(con, brokerlocal.SlotDefault)
		return err
	}); err != nil {
		return store.CredentialMeta{}, false
	}
	return meta, ok
}

// Of returns the key of a connection.
func (k *Keys) Of(ctx context.Context, con string) Key {
	rec, ok, err := k.st.Record(con)
	if err != nil || !ok || rec.Account == "" {
		return Key{}
	}
	m, ok := k.st.Manifests().Get(rec.Connector, rec.Major)
	if !ok || m.Manifest.RateShare == nil {
		return Key{}
	}
	if m.Manifest.RateShare.By == manifest.RateShareAccount {
		return Key{Limit: rec.Connector + "\x00" + rec.Account}
	}
	within, ok := m.Manifest.RateSharePlace(rec.Account)
	if !ok {
		return Key{}
	}
	key := Key{Place: rec.Connector + "\x00" + within}
	if app := k.app(ctx, con); app != "" {
		key.Limit = rec.Connector + "\x00" + app + "\x00" + within
	}
	return key
}

// app is the service's id of the app a connection's credential belongs to: what the service's answer named at the
// sign-in, else what the connection's stream named, else "". The sign-in's is in the sealed credential, so it is read once
// for each stored credential.
func (k *Keys) app(ctx context.Context, con string) string {
	meta, ok := k.credential(con)
	k.mu.Lock()
	seen, have := k.apps[con]
	by := k.told[con]
	k.mu.Unlock()
	told := ""
	// Each renewal of a sign-in writes it anew, so only a pasted token goes by its fingerprint.
	if by.kind == meta.Kind && (meta.Kind == store.KindOAuth2 || by.fingerprint == meta.Fingerprint) {
		told = by.app
	}
	if !ok || meta.Kind != store.KindOAuth2 {
		return told
	}
	if !have || seen.fingerprint != meta.Fingerprint {
		c, err := k.st.Store().Credential(ctx, con, brokerlocal.SlotDefault)
		if err != nil {
			return told
		}
		c.Secret.Clear()
		seen = signIn{fingerprint: c.Fingerprint}
		if c.App != nil {
			seen.app = c.App.ID
		}
		k.mu.Lock()
		k.apps[con] = seen
		k.mu.Unlock()
	}
	if seen.app != "" {
		return seen.app
	}
	return told
}
