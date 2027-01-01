package outbound

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/store"
)

// This file collects every secret value of a connection, so step 12's leak scan of any answer (an op call, a poll,
// a held request, a stream's pushed message) replaces echoes of all of them, not only of the value its own request
// carried: a Slack poll that returns a message quoting the app-level token (the stream slot) is redacted like the
// streamed copy of the same message.
//
// A connection's secrets are the values of every credential slot (a token; an OAuth access and refresh token; an
// app's client secret), those of the host's app with which it signed in, and the values registered with Conceal while they live (a socket URL's single-use ticket).
//
// Plaintext in memory: to avoid opening every slot's credential on every call, the decoded values of a slot are
// cached, keyed by the stored row's fingerprint (store.CredentialMeta.Fingerprint, new on every write, also when a
// deleted slot is set again at the same version). An entry is zeroed and dropped when its slot is written again,
// when a call of the connection finds the slot empty, when its credential is destroyed or deleted (Forget), and when no call of the connection used it for SecretIdle (so
// a removed connection's values leave memory too). The broker can decrypt its credentials at will anyway; the cache
// only bounds how long plaintext lingers.

// SecretIdle is how long a slot's cached secret values stay in memory without a call of their connection.
const SecretIdle = 10 * time.Minute

// secretCache holds the decoded secret values of connections' slots, by "<con>\x00<slot>", and the values
// registered with Conceal, by connection.
type secretCache struct {
	mu    sync.Mutex
	slots map[string]*cachedSlot
	live  map[string]map[uint64][][]byte
	next  uint64
	swept time.Time
	gone  uint64 // counts Forget
}

type cachedSlot struct {
	fp   [32]byte
	vals [][]byte
	app  string // the client id of the app that a sign-in was made with
	used time.Time
}

// Forget clears the cached secret values of a connection whose credential is gone.
func (o *Outbound) Forget(con string) {
	c := &o.secrets
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone++
	for key, cs := range c.slots {
		if strings.HasPrefix(key, con+"\x00") {
			clearAll(cs.vals)
			delete(c.slots, key)
		}
	}
}

// reading is called before a credential is opened for the cache, and its result given to keep.
func (c *secretCache) reading() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gone
}

// keep caches a slot's values, unless a credential went since reading: it may be this one.
func (c *secretCache) keep(key string, cs *cachedSlot, reading uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone != reading {
		clearAll(cs.vals)
		return
	}
	if old := c.slots[key]; old != nil {
		clearAll(old.vals)
	}
	if c.slots == nil {
		c.slots = map[string]*cachedSlot{}
	}
	c.slots[key] = cs
}

// Conceal adds values to a connection's secrets until release is called, for a secret the broker holds only in
// memory (a socket URL's ticket). Values shorter than leakscan.MinSecretLen are ignored by the scan. Conceal keeps
// its own copies; release zeroes them and may be called more than once.
func (o *Outbound) Conceal(con string, vals ...[]byte) (release func()) {
	cp := make([][]byte, 0, len(vals))
	for _, v := range vals {
		if len(v) > 0 {
			cp = append(cp, slices.Clone(v))
		}
	}
	c := &o.secrets
	c.mu.Lock()
	if c.live == nil {
		c.live = map[string]map[uint64][][]byte{}
	}
	c.next++
	id := c.next
	if c.live[con] == nil {
		c.live[con] = map[uint64][][]byte{}
	}
	c.live[con][id] = cp
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			delete(c.live[con], id)
			if len(c.live[con]) == 0 {
				delete(c.live, con)
			}
			c.mu.Unlock()
			clearAll(cp)
		})
	}
}

// ConnectionSecrets returns copies of every secret value of the connection (see the file comment), for a leak scan
// of content that reaches the broker without an answer of its own (a stream's pushed message); the caller clears
// them when done. Each call reflects the slots as stored now, so a long-lived stream picks up rotated values.
func (o *Outbound) ConnectionSecrets(ctx context.Context, con string) [][]byte {
	return o.connectionSecrets(ctx, con, nil)
}

// connectionSecrets returns copies of every secret value of the connection that is not in have, for the caller to
// append to what it scans for and clear. Slots that can't be read are skipped: their values are unknown to the
// broker as much as to the scan. Above leakscan.MaxSecrets values in all, it logs a warning; the scan still looks
// for every value (it never drops one).
func (o *Outbound) connectionSecrets(ctx context.Context, con string, have [][]byte) [][]byte {
	var metas []store.CredentialMeta
	connector := ""
	_ = o.st.View(func(tx *store.Tx) error {
		metas = tx.Credentials(con)
		rec, _, err := tx.Record(con)
		connector = rec.Connector
		return err
	})
	c := &o.secrets
	now := time.Now()
	present := map[string]bool{}
	var out [][]byte
	add := func(vals [][]byte) {
		for _, v := range vals {
			if len(v) < leakscan.MinSecretLen || containsBytes(have, v) || containsBytes(out, v) {
				continue
			}
			out = append(out, slices.Clone(v))
		}
	}
	// get adds the values of one credential and returns the client id of its app.
	get := func(key string, fp [32]byte, read func() ([][]byte, string, error)) string {
		present[key] = true
		c.mu.Lock()
		if cs := c.slots[key]; cs != nil && cs.fp == fp {
			defer c.mu.Unlock()
			cs.used = now
			add(cs.vals) // copies, under the lock: a concurrent rotation can't zero them meanwhile
			return cs.app
		}
		c.mu.Unlock()
		reading := c.reading()
		vals, app, err := read()
		if err != nil {
			return ""
		}
		add(vals) // this answer gets what was just read, whatever another call does with the cache meanwhile
		c.keep(key, &cachedSlot{fp: fp, vals: vals, app: app, used: now}, reading)
		return app
	}
	for _, m := range metas {
		key := con + "\x00" + m.Slot
		client := get(key, m.Fingerprint, func() ([][]byte, string, error) { return o.slotSecrets(ctx, con, m.Slot) })
		if o.c.Apps == nil || client == "" {
			continue
		}
		if app, err := o.c.Apps.App(connector, client); err == nil {
			get(key+"\x00"+client, app.Fingerprint, func() ([][]byte, string, error) { return o.hostSecrets(ctx, connector, client) })
		}
	}
	c.mu.Lock()
	prefix := con + "\x00"
	for key, cs := range c.slots {
		if strings.HasPrefix(key, prefix) && !present[key] {
			clearAll(cs.vals) // the slot was emptied (or the connection removed)
			delete(c.slots, key)
		}
	}
	if now.Sub(c.swept) > time.Minute {
		c.swept = now
		for key, cs := range c.slots {
			if now.Sub(cs.used) > SecretIdle {
				clearAll(cs.vals)
				delete(c.slots, key)
			}
		}
	}
	for _, vals := range c.live[con] {
		add(vals)
	}
	c.mu.Unlock()
	if n := len(have) + len(out); n > leakscan.MaxSecrets {
		o.log().Warn("outbound: a connection has more secret values than expected; all are scanned for",
			"con", con, "values", n, "expected_max", leakscan.MaxSecrets)
	}
	return out
}

// slotSecrets opens a slot's current credential and returns its secret values: the token, an OAuth access and
// refresh token, an app's client secret. For a sign-in it also returns the client id of its app.
func (o *Outbound) slotSecrets(ctx context.Context, con, slot string) ([][]byte, string, error) {
	cred, err := o.st.Credential(ctx, con, slot)
	if err != nil {
		return nil, "", err
	}
	defer cred.Secret.Clear()
	client := ""
	if cred.App != nil {
		client = cred.App.Client
	}
	switch cred.Kind {
	case store.KindOAuth2:
		t, err := oauth.DecodeTokens(cred.SecretUnsent())
		if err != nil {
			return nil, "", err
		}
		out := [][]byte{slices.Clone(t.Access)}
		if len(t.Refresh) > 0 {
			out = append(out, slices.Clone(t.Refresh))
		}
		if t.Client != nil && len(t.Client.Secret) > 0 { // an MCP server's own sign-in's client secret
			out = append(out, slices.Clone(t.Client.Secret))
		}
		t.Clear()
		return out, client, nil
	default: // store.KindToken, store.KindApp: the secret itself
		return [][]byte{slices.Clone(cred.SecretUnsent())}, "", nil
	}
}

// hostSecrets opens the secrets of one of the host's apps.
func (o *Outbound) hostSecrets(ctx context.Context, connector, client string) ([][]byte, string, error) {
	creds, err := o.c.Apps.Secrets(ctx, connector, client)
	var out [][]byte
	for _, c := range creds {
		out = append(out, slices.Clone(c.SecretUnsent()))
		c.Secret.Clear()
	}
	return out, "", err
}

func (o *Outbound) log() *slog.Logger {
	if o.c.Log != nil {
		return o.c.Log
	}
	return slog.Default()
}

func containsBytes(list [][]byte, v []byte) bool {
	return slices.ContainsFunc(list, func(x []byte) bool { return string(x) == string(v) })
}
