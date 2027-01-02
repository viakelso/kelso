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
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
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
	// ErrKeyLeft is returned for a change that is made, when only the key of a former secret is still there.
	ErrKeyLeft = errors.New("pool: the change is made, but the key of a former secret couldn't be destroyed yet: the next change or start of the pool tries again")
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
	ForAgents bool     // the host states that it is marked for AI agents at the service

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
	ForAgents bool       `cbor:"for_agents,omitempty"`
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
	return OAuthApp{Connector: r.Connector, ClientID: r.Client, Owner: r.Owner, For: r.For, Servers: r.Secret.Servers, ForAgents: r.ForAgents,
		order: r.Order, fingerprint: sha256.Sum256(bytes.Join(secrets, nil))}
}

// Apps are the pool's OAuth apps. It is safe for concurrent use.
type Apps struct {
	Log *slog.Logger // what the host has to look at, set before use

	r  *Register
	kw keywrap.KeyWrapper
	mu sync.Mutex // one change at a time: another one's new key is among those that go until its row is written

	toldMu sync.Mutex
	told   map[string]time.Time
}

// tellAgain is how long the log is silent about the same trouble with the same app. Every call that needs a renewal meets it.
const tellAgain = 10 * time.Minute

// Apps returns the apps of this register, whose secrets kw keeps.
func (r *Register) Apps(kw keywrap.KeyWrapper) *Apps {
	return &Apps{Log: slog.New(slog.DiscardHandler), r: r, kw: kw, told: map[string]time.Time{}}
}

func oauthKey(connector, client string) []byte { return []byte(connector + "\x00" + client) }

// SetSecret enters an app, or a new secret of one that is there. The secret before stays beside the new one until ForgetPrevious,
// because a service may take the old one for a while longer, or not the new one yet. Entering the present one again keeps it, too.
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
	again := false
	if row, ok, err := s.row(connector, client); err != nil {
		return false, err
	} else if ok {
		if row.Owner != owner {
			return false, ErrAppFixed
		}
		if present, err := s.decrypt(ctx, row, row.Secret); err == nil { // one that doesn't open is replaced like any other
			again = bytes.Equal(present, secret)
			clear(present)
		}
	}
	next, err := s.seal(ctx, connector, client, servers, secret)
	if err != nil {
		return false, s.settle(ctx, err)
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
			was := row.Secret
			ending := &was
			if !again {
				ending, row.Previous = row.Previous, &was
			}
			if ending != nil {
				if err := ends.Put([]byte(ending.Space), []byte{1}); err != nil {
					return err
				}
			}
		}
		row.Secret = next
		return errors.Join(ends.Delete([]byte(next.Space)), putOAuthRow(b, row))
	}); err != nil {
		return false, s.settle(ctx, err)
	}
	return created, s.settle(ctx, nil)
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

// MarkForAgents states that an app is marked for AI agents at the service, or takes that back, for accounts connected from then on.
func (s *Apps) MarkForAgents(connector, client string, marked bool) error {
	return s.change(connector, client, func(row *oauthRow, _ *bolt.Bucket) error {
		row.ForAgents = marked
		return nil
	})
}

// ForgetPrevious destroys the secret before the present one.
func (s *Apps) ForgetPrevious(ctx context.Context, connector, client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settle(ctx, s.change(connector, client, func(row *oauthRow, ends *bolt.Bucket) error {
		if row.Previous == nil {
			return nil
		}
		space := row.Previous.Space
		row.Previous = nil
		return ends.Put([]byte(space), []byte{1})
	}))
}

// Remove takes an app away with its secrets. What people signed in to with it can't be renewed any more.
func (s *Apps) Remove(ctx context.Context, connector, client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settle(ctx, s.r.update(func(tx *bolt.Tx) error {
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
	}))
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
	return signInApp(all, connector, managingApp)
}

func signInApp(all []OAuthApp, connector, managingApp string) (OAuthApp, error) {
	all = slices.DeleteFunc(slices.Clone(all), func(a OAuthApp) bool { return a.Connector != connector || !a.MayUse(managingApp) })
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

// OAuthApp says whether the host has an app, and which managing app's own it is, "" for one of the host's.
func (r *Register) OAuthApp(connector, client string) (owner string, known bool, err error) {
	row, ok, err := (&Apps{r: r}).row(connector, client)
	return row.Owner, ok, err
}

// Open returns the secrets of an app, the present one first, as credentials that go only to the servers they were entered for. The
// caller clears them.
func (s *Apps) Open(ctx context.Context, connector, client string) ([]store.Credential, error) {
	return s.openFor(ctx, connector, client, func(OAuthApp) error { return nil })
}

// openFor opens the secrets of an app that may allows. It opens those of the very row that may saw: under the same client id there
// can be another product's app a moment later. If the host replaced the secret meanwhile, its key is gone, and the app is read and
// asked for once more.
func (s *Apps) openFor(ctx context.Context, connector, client string, may func(OAuthApp) error) ([]store.Credential, error) {
	for again := false; ; again = true {
		row, ok, err := s.row(connector, client)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrNoApp
		}
		if err := may(row.app()); err != nil {
			return nil, err
		}
		if out, err := s.openRow(ctx, row); again || !keyGone(err) {
			return out, err
		}
	}
}

func (s *Apps) openRow(ctx context.Context, row oauthRow) ([]store.Credential, error) {
	present, err := s.open(ctx, row, row.Secret)
	if err != nil {
		return nil, err
	}
	if row.Previous == nil {
		return []store.Credential{present}, nil
	}
	before, err := s.open(ctx, row, *row.Previous)
	switch {
	case keyGone(err): // it was ended, which an older register that was brought back doesn't know
		return []store.Credential{present}, nil
	case err != nil:
		present.Secret.Clear()
		return nil, err
	}
	return []store.Credential{present, before}, nil
}

// keyGone reports whether a secret doesn't open because its key was destroyed.
func keyGone(err error) bool {
	return errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrDisabled)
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
	o.tell(connector, "", err)
	return a.meta(), err
}

// App returns one app, also when these workspaces may not use it any more.
func (o AppsOf) App(connector, client string) (store.CredentialMeta, error) {
	a, err := o.s.App(connector, client)
	return a.meta(), err
}

// Use opens the secrets of an app that these workspaces may use.
func (o AppsOf) Use(ctx context.Context, connector, client string) ([]store.Credential, error) {
	out, err := o.s.openFor(ctx, connector, client, func(a OAuthApp) error {
		if !a.MayUse(o.managingApp) {
			return ErrNoApp
		}
		return nil
	})
	o.tell(connector, client, err)
	return out, err
}

// NoUse writes down for the host that an app which these workspaces may use is of no use to them.
func (o AppsOf) NoUse(connector, client, refusal string) {
	said := "the service refuses an OAuth app that people of a workspace sign in with: enter its present secret (pool oauth-app set)"
	if refusal == grant.RefusalCredentialMoved {
		said = "the secret of an OAuth app that a workspace needs wasn't entered for the server it would go to: enter it again (pool oauth-app set)"
	}
	if log := o.again(connector, client, refusal); log != nil {
		log.Warn(said + o.whose(connector, client))
	}
}

// whose says who has the new secret of an app, where that isn't the host.
func (o AppsOf) whose(connector, client string) string {
	if a, err := o.s.App(connector, client); err != nil || a.Owner == "" {
		return ""
	}
	return ". The app is the managing app's own, so its owner has to give you the secret"
}

// tell writes down for the host why these workspaces can't use an app. client is "" for a new sign-in.
func (o AppsOf) tell(connector, client string, err error) {
	if err == nil {
		return
	}
	missing := errors.Is(err, ErrNoApp)
	log := o.again(connector, client, strconv.FormatBool(missing))
	switch {
	case log == nil:
	case missing:
		log.Warn("a workspace needs an OAuth app that this pool doesn't have or that its managing app may not use (see pool oauth-app list)")
	default:
		log.Error("an OAuth app that a workspace needs can't be opened (see pool oauth-app list)"+o.whose(connector, client), "err", err)
	}
}

// again is the log for a trouble with an app, or nil when the host was told of it lately.
func (o AppsOf) again(connector, client, trouble string) *slog.Logger {
	s, now := o.s, time.Now()
	key := strings.Join([]string{connector, client, o.managingApp, trouble}, "\x00")
	s.toldMu.Lock()
	maps.DeleteFunc(s.told, func(_ string, at time.Time) bool { return now.Sub(at) >= tellAgain })
	_, told := s.told[key]
	if !told {
		s.told[key] = now
	}
	s.toldMu.Unlock()
	if told {
		return nil
	}
	return s.Log.With("connector", connector, "client_id", client, "managing_app", o.managingApp)
}

// Secrets opens the secrets of an app to look for them.
func (o AppsOf) Secrets(ctx context.Context, connector, client string) ([]store.Credential, error) {
	return o.s.Open(ctx, connector, client)
}

func (a OAuthApp) meta() store.CredentialMeta {
	return store.CredentialMeta{Slot: brokerlocal.SlotApp, Kind: store.KindApp, ClientID: a.ClientID, Servers: a.Servers, Fingerprint: a.fingerprint}
}

func (s *Apps) decrypt(ctx context.Context, row oauthRow, x appSecret) ([]byte, error) {
	ref, err := aead.ParseKeyRef(x.KRef)
	if err != nil || string(ref.Workspace) != x.Space {
		return nil, errors.New("pool: an OAuth app's key reference can't be read")
	}
	pt, err := aead.Open(ctx, s.kw, aead.Sealed{Ciphertext: x.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: x.WDEK}},
		appAAD(x.Space, row.Connector, row.Client, x.Servers))
	if err != nil {
		return nil, fmt.Errorf("pool: the secret of an OAuth app doesn't open: %w", err)
	}
	return pt, nil
}

func (s *Apps) open(ctx context.Context, row oauthRow, x appSecret) (store.Credential, error) {
	pt, err := s.decrypt(ctx, row, x)
	if err != nil {
		return store.Credential{}, err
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

// settle ends a change that had the outcome err: it destroys the keys of secrets that are gone. Callers hold s.mu.
func (s *Apps) settle(ctx context.Context, err error) error {
	left := s.endKeys(ctx)
	if left == nil || err != nil {
		return errors.Join(err, left)
	}
	return fmt.Errorf("%w: %w", ErrKeyLeft, left)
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
	var errs []error
	for _, space := range spaces {
		if err := s.kw.ScheduleDestroy(ctx, keywrap.WorkspaceID(space), 0); err != nil && !errors.Is(err, keywrap.ErrNotFound) {
			errs = append(errs, fmt.Errorf("pool: destroy the key of an OAuth app's former secret: %w", err))
			continue
		}
		if err := s.r.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketKeyEnds).Delete([]byte(space)) }); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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

// CanUse checks the host's current permission without opening any OAuth app secret. forAgents: the host states that the app is
// marked for AI agents at the service.
func (o AppsOf) CanUse(connector, client string) (forAgents bool, err error) {
	a, err := o.s.App(connector, client)
	if err != nil {
		return false, err
	}
	if !a.MayUse(o.managingApp) {
		return false, ErrNoApp
	}
	return a.ForAgents, nil
}
