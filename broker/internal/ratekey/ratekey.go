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

// Token is the stored credential a stream connected with: its slot and store.CredentialMeta.Fingerprint.
type Token struct {
	Slot        string
	Fingerprint [32]byte
}

// named is the app a stream named.
type named struct {
	app  string
	by   Token  // the stream's token, which the app belongs to
	kind string // of the credential the connection's calls carried then
}

// New returns the keys of st's connections.
func New(st *state.State) *Keys {
	return &Keys{st: st, apps: map[string]signIn{}, told: map[string]named{}}
}

// StreamApp notes the app that a connection's stream named when it connected with the token by. It holds as long as that
// token is stored: only another one makes the stream name an app again.
func (k *Keys) StreamApp(con string, by Token, app string) {
	meta, _ := k.credential(con, brokerlocal.SlotDefault)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.told[con] = named{app: app, by: by, kind: meta.Kind}
}

func (k *Keys) credential(con, slot string) (store.CredentialMeta, bool) {
	var meta store.CredentialMeta
	var ok bool
	if err := k.st.Store().View(func(tx *store.Tx) (err error) {
		meta, ok, err = tx.CredentialMeta(con, slot)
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
	meta, ok := k.credential(con, brokerlocal.SlotDefault)
	k.mu.Lock()
	seen, have := k.apps[con]
	stream := k.told[con]
	k.mu.Unlock()
	told := ""
	if stream.app != "" && stream.kind == meta.Kind {
		if now, ok := k.credential(con, stream.by.Slot); ok && now.Fingerprint == stream.by.Fingerprint {
			told = stream.app
		}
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
