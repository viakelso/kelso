package pool

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file keeps the OAuth apps with which people sign in in the pool's managed workspaces (docs/design/37, OAuth apps). They
// are the host's, or a managing app's own. Their secrets stay here: no store gets one, and no order of the gateway ends one.

var (
	// ErrNoApp is returned when the host has no app that a managing app may use for a connector.
	ErrNoApp = fmt.Errorf("pool: no such OAuth app: %w", store.ErrNotFound)
	// ErrAppFixed is returned for an app that stands in the register with another owner.
	ErrAppFixed = errors.New("pool: this client id belongs to another owner, and an app's owner doesn't change")
)

var (
	bucketOAuth = []byte("oauth_apps") // by connector and client id
	// bucketKeyEnds names the key spaces whose keys go: of a secret that was replaced, and of one that isn't written yet. A crash
	// in between leaves no key behind that nobody knows of.
	bucketKeyEnds = []byte("oauth_key_ends")

	connectorForm = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	clientForm    = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)
)

// maxAppSecret bounds an app's secret.
const maxAppSecret = 4096

// appKeys begins the name of a secret's own key space. No store's and no workspace's begins like this.
const appKeys = "oauthapp_"

// OAuthApp is an app without its secret. Connector, ClientID and Owner never change: another client id is another app.
type OAuthApp struct {
	Connector string
	ClientID  string
	Owner     string   // the managing app whose own it is, "" for the host's
	For       []string // the managing apps that may use one of the host's
	Servers   []string // where the secret may go, as store.Credential.Servers
	Previous  bool     // the secret before is tried, too

	order       uint64
	fingerprint [32]byte // of its secrets
}

// MayUse reports whether a managing app's workspaces may sign in with the app, and go on with a sign-in made with it.
func (a OAuthApp) MayUse(managingApp string) bool {
	return managingApp != "" && (a.Owner == managingApp || a.Owner == "" && slices.Contains(a.For, managingApp))
}

type oauthRow struct {
	V         uint       `cbor:"v"`
	Connector string     `cbor:"connector"`
	Client    string     `cbor:"client"`
	Owner     string     `cbor:"owner"`
	For       []string   `cbor:"for"`
	Order     uint64     `cbor:"order"` // of several apps the newest one is for new sign-ins
	Secret    appSecret  `cbor:"secret"`
	Previous  *appSecret `cbor:"previous,omitempty"`
}

type appSecret struct {
	Space   string   `cbor:"space"`
	KRef    string   `cbor:"kref"`
	WDEK    []byte   `cbor:"wdek"`
	CT      []byte   `cbor:"ct"`
	Servers []string `cbor:"servers"`
}

func (r oauthRow) app() OAuthApp {
	secrets := [][]byte{r.Secret.CT}
	if r.Previous != nil {
		secrets = append(secrets, r.Previous.CT)
	}
	return OAuthApp{Connector: r.Connector, ClientID: r.Client, Owner: r.Owner, For: r.For, Servers: r.Secret.Servers,
		Previous: r.Previous != nil, order: r.Order, fingerprint: sha256.Sum256(bytes.Join(secrets, nil))}
}

// Apps are the pool's OAuth apps. It is safe for concurrent use.
type Apps struct {
	r  *Register
	kw keywrap.KeyWrapper
	mu sync.Mutex // one change at a time: another one's new key is among those that go until its row is written
}

// Apps returns the apps of this register, whose secrets kw keeps.
func (r *Register) Apps(kw keywrap.KeyWrapper) *Apps { return &Apps{r: r, kw: kw} }

func oauthKey(connector, client string) []byte { return []byte(connector + "\x00" + client) }

// SetSecret enters an app, or a new secret of one that is there. The secret before stays beside the new one until ForgetPrevious,
// because a service may take the old one for a while longer, or not the new one yet.
func (s *Apps) SetSecret(ctx context.Context, connector, client, owner string, servers []string, secret []byte) (created bool, err error) {
	switch {
	case !connectorForm.MatchString(connector):
		return false, fmt.Errorf("%w: connector", ErrInvalid)
	case !clientForm.MatchString(client):
		return false, fmt.Errorf("%w: client id", ErrInvalid)
	case owner != "" && !appForm.MatchString(owner):
		return false, fmt.Errorf("%w: managing app", ErrInvalid)
	case len(servers) == 0 || len(secret) == 0 || len(secret) > maxAppSecret:
		return false, fmt.Errorf("%w: an app needs a secret of at most %d bytes and the servers it is for", ErrInvalid, maxAppSecret)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if row, ok, err := s.row(connector, client); err != nil {
		return false, err
	} else if ok && row.Owner != owner {
		return false, ErrAppFixed
	}
	next, err := s.seal(ctx, connector, client, servers, secret)
	if err != nil {
		return false, errors.Join(err, s.endKeys(ctx))
	}
	if err := s.r.update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketOAuth)
		if err != nil {
			return err
		}
		ends := tx.Bucket(bucketKeyEnds)
		row, ok, err := oauthRowOf(b, connector, client)
		if err != nil {
			return err
		}
		if !ok {
			created = true
			n, err := b.NextSequence()
			if err != nil {
				return err
			}
			row = oauthRow{V: 1, Connector: connector, Client: client, Owner: owner, For: []string{}, Order: n}
		} else {
			if row.Previous != nil {
				if err := ends.Put([]byte(row.Previous.Space), []byte{1}); err != nil {
					return err
				}
			}
			was := row.Secret
			row.Previous = &was
		}
		row.Secret = next
		return errors.Join(ends.Delete([]byte(next.Space)), putOAuthRow(b, row))
	}); err != nil {
		return false, errors.Join(err, s.endKeys(ctx))
	}
	return created, s.endKeys(ctx)
}

// Allow lets a managing app's workspaces use one of the host's apps, or no longer: also the sign-ins made with it end at their
// next renewal then.
func (s *Apps) Allow(connector, client, managingApp string, allow bool) error {
	if !appForm.MatchString(managingApp) {
		return fmt.Errorf("%w: managing app", ErrInvalid)
	}
	return s.change(connector, client, func(row *oauthRow, _ *bolt.Bucket) error {
		if row.Owner != "" {
			return fmt.Errorf("%w: a managing app's own app is for that one alone", ErrNotAllowed)
		}
		row.For = slices.DeleteFunc(row.For, func(a string) bool { return a == managingApp })
		if allow {
			row.For = append(row.For, managingApp)
			slices.Sort(row.For)
		}
		return nil
	})
}

// ForgetPrevious destroys the secret before the present one.
func (s *Apps) ForgetPrevious(ctx context.Context, connector, client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.change(connector, client, func(row *oauthRow, ends *bolt.Bucket) error {
		if row.Previous == nil {
			return nil
		}
		space := row.Previous.Space
		row.Previous = nil
		return ends.Put([]byte(space), []byte{1})
	}), s.endKeys(ctx))
}

// Remove takes an app away with its secrets. What people signed in to with it can't be renewed any more.
func (s *Apps) Remove(ctx context.Context, connector, client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.r.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketOAuth)
		row, ok, err := oauthRowOf(b, connector, client)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNoApp
		}
		ends, err := tx.CreateBucketIfNotExists(bucketKeyEnds)
		if err != nil {
			return err
		}
		if row.Previous != nil {
			err = ends.Put([]byte(row.Previous.Space), []byte{1})
		}
		return errors.Join(err, ends.Put([]byte(row.Secret.Space), []byte{1}), b.Delete(oauthKey(connector, client)))
	}), s.endKeys(ctx))
}

// All lists the apps.
func (s *Apps) All() (out []OAuthApp, err error) {
	err = s.r.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketOAuth)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			row, err := readOAuthRow(v)
			out = append(out, row.app())
			return err
		})
	})
	return out, err
}

// ForSignIn returns the app with which a managing app's workspaces sign in: its own, else one of the host's that it may use. Of
// several it is the one that was entered last.
func (s *Apps) ForSignIn(connector, managingApp string) (OAuthApp, error) {
	all, err := s.All()
	if err != nil {
		return OAuthApp{}, err
	}
	all = slices.DeleteFunc(all, func(a OAuthApp) bool { return a.Connector != connector || !a.MayUse(managingApp) })
	if len(all) == 0 {
		return OAuthApp{}, ErrNoApp
	}
	return slices.MaxFunc(all, func(a, b OAuthApp) int {
		if own := strings.Compare(a.Owner, b.Owner); own != 0 { // "" is the host's
			return own
		}
		return cmp.Compare(a.order, b.order)
	}), nil
}

// App returns one app.
func (s *Apps) App(connector, client string) (OAuthApp, error) {
	row, ok, err := s.row(connector, client)
	if err == nil && !ok {
		err = ErrNoApp
	}
	return row.app(), err
}

// Open returns the secrets of an app, the present one first, as credentials that go only to the servers they were entered for. The
// caller clears them.
func (s *Apps) Open(ctx context.Context, connector, client string) ([]store.Credential, error) {
	row, ok, err := s.row(connector, client)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoApp
	}
	var out []store.Credential
	for _, x := range []*appSecret{&row.Secret, row.Previous} {
		if x == nil {
			continue
		}
		c, err := s.open(ctx, row, *x)
		if err != nil {
			for _, c := range out {
				c.Secret.Clear()
			}
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Of returns the apps as the workspaces of one managing app use them (oauth.HostApps).
func (s *Apps) Of(managingApp string) AppsOf { return AppsOf{s, managingApp} }

// AppsOf are the apps for the workspaces of one managing app.
type AppsOf struct {
	s           *Apps
	managingApp string
}

// ForSignIn returns the app for a new sign-in.
func (o AppsOf) ForSignIn(connector string) (store.CredentialMeta, error) {
	a, err := o.s.ForSignIn(connector, o.managingApp)
	return a.meta(), err
}

// App returns one app, also when these workspaces may not use it any more.
func (o AppsOf) App(connector, client string) (store.CredentialMeta, error) {
	a, err := o.s.App(connector, client)
	return a.meta(), err
}

// Use opens the secrets of an app that these workspaces may use.
func (o AppsOf) Use(ctx context.Context, connector, client string) ([]store.Credential, error) {
	a, err := o.s.App(connector, client)
	if err != nil {
		return nil, err
	}
	if !a.MayUse(o.managingApp) {
		return nil, ErrNoApp
	}
	return o.s.Open(ctx, connector, client)
}

// Secrets opens the secrets of an app to look for them.
func (o AppsOf) Secrets(ctx context.Context, connector, client string) ([]store.Credential, error) {
	return o.s.Open(ctx, connector, client)
}

func (a OAuthApp) meta() store.CredentialMeta {
	return store.CredentialMeta{Slot: brokerlocal.SlotApp, Kind: store.KindApp, ClientID: a.ClientID, Servers: a.Servers, Fingerprint: a.fingerprint}
}

func (s *Apps) open(ctx context.Context, row oauthRow, x appSecret) (store.Credential, error) {
	ref, err := aead.ParseKeyRef(x.KRef)
	if err != nil || string(ref.Workspace) != x.Space {
		return store.Credential{}, errors.New("pool: an OAuth app's key reference can't be read")
	}
	pt, err := aead.Open(ctx, s.kw, aead.Sealed{Ciphertext: x.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: x.WDEK}},
		appAAD(x.Space, row.Connector, row.Client, x.Servers))
	if err != nil {
		return store.Credential{}, fmt.Errorf("pool: the secret of an OAuth app doesn't open: %w", err)
	}
	return store.Credential{Slot: brokerlocal.SlotApp, Kind: store.KindApp, ClientID: row.Client, Secret: store.NewSecret(pt),
		Servers: slices.Clone(x.Servers), Fingerprint: sha256.Sum256(x.CT)}, nil
}

// appAAD binds a secret to its app and to the servers it may go to.
func appAAD(space, connector, client string, servers []string) []byte {
	return aead.Frame(append([]string{string(keywrap.PurposeCredential), space, "pool_oauth_app", connector, client}, servers...)...)
}

func (s *Apps) seal(ctx context.Context, connector, client string, servers []string, secret []byte) (appSecret, error) {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	x := appSecret{Space: appKeys + hex.EncodeToString(b[:]), Servers: slices.Sorted(slices.Values(servers))}
	if err := s.r.update(func(tx *bolt.Tx) error {
		ends, err := tx.CreateBucketIfNotExists(bucketKeyEnds)
		if err != nil {
			return err
		}
		return ends.Put([]byte(x.Space), []byte{1}) // until its row is written
	}); err != nil {
		return x, err
	}
	ref, err := s.kw.Rotate(ctx, keywrap.WorkspaceID(x.Space), keywrap.PurposeCredential)
	if err != nil {
		return x, fmt.Errorf("pool: a key for an OAuth app: %w", err)
	}
	if x.KRef, err = aead.MarshalKeyRef(ref); err != nil {
		return x, err
	}
	sealed, err := aead.Seal(ctx, s.kw, ref, secret, appAAD(x.Space, connector, client, x.Servers))
	x.CT, x.WDEK = sealed.Ciphertext, sealed.Wrapped.Ciphertext
	return x, err
}

// EndKeys destroys the keys of secrets that are gone, where that failed before or was cut short.
func (s *Apps) EndKeys(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endKeys(ctx)
}

// endKeys destroys the keys of secrets that are gone. What fails stays named, and goes with the next change. Callers hold s.mu.
func (s *Apps) endKeys(ctx context.Context) error {
	var spaces []string
	if err := s.r.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKeyEnds)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, _ []byte) error { spaces = append(spaces, string(k)); return nil })
	}); err != nil {
		return err
	}
	for _, space := range spaces {
		if err := s.kw.ScheduleDestroy(ctx, keywrap.WorkspaceID(space), 0); err != nil && !errors.Is(err, keywrap.ErrNotFound) {
			return fmt.Errorf("pool: destroy the key of an OAuth app's former secret: %w", err)
		}
		if err := s.r.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketKeyEnds).Delete([]byte(space)) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Apps) change(connector, client string, fn func(row *oauthRow, ends *bolt.Bucket) error) error {
	return s.r.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketOAuth)
		row, ok, err := oauthRowOf(b, connector, client)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNoApp
		}
		ends, err := tx.CreateBucketIfNotExists(bucketKeyEnds)
		if err != nil {
			return err
		}
		if err := fn(&row, ends); err != nil {
			return err
		}
		return putOAuthRow(b, row)
	})
}

func (s *Apps) row(connector, client string) (row oauthRow, ok bool, err error) {
	err = s.r.db.View(func(tx *bolt.Tx) error {
		row, ok, err = oauthRowOf(tx.Bucket(bucketOAuth), connector, client)
		return err
	})
	return row, ok, err
}

func oauthRowOf(b *bolt.Bucket, connector, client string) (oauthRow, bool, error) {
	if b == nil {
		return oauthRow{}, false, nil
	}
	v := b.Get(oauthKey(connector, client))
	if v == nil {
		return oauthRow{}, false, nil
	}
	row, err := readOAuthRow(v)
	return row, err == nil, err
}

func readOAuthRow(v []byte) (oauthRow, error) {
	var row oauthRow
	if err := dcbor.Unmarshal(v, &row); err != nil || row.V != 1 {
		return oauthRow{}, errors.New("pool: an OAuth app in the register can't be read")
	}
	return row, nil
}

func putOAuthRow(b *bolt.Bucket, row oauthRow) error {
	v, err := dcbor.Marshal(row)
	if err != nil {
		return err
	}
	return b.Put(oauthKey(row.Connector, row.Client), v)
}
