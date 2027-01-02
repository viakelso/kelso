package state_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

const theAccount, theToken = "583231", "token-of-the-account"

// poolKeys is a keyring that can fail to destroy and to compute names.
type poolKeys struct {
	*localfile.Keyring
	mu          sync.Mutex
	fail, noMAC bool
	before      func() // of the next Wrap
}

// beforeWrap runs f once, while a credential is sealed.
func (k *poolKeys) beforeWrap(f func()) { k.mu.Lock(); k.before = f; k.mu.Unlock() }

func (k *poolKeys) Wrap(ctx context.Context, ref keywrap.KeyRef, dek, aad []byte) (keywrap.WrappedKey, error) {
	k.mu.Lock()
	f := k.before
	k.before = nil
	k.mu.Unlock()
	if f != nil {
		f()
	}
	return k.Keyring.Wrap(ctx, ref, dek, aad)
}

func (k *poolKeys) withoutMAC(v bool) { k.mu.Lock(); k.noMAC = v; k.mu.Unlock() }

func (k *poolKeys) MAC(ctx context.Context, ref keywrap.KeyRef, label string, data []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.noMAC {
		return nil, errors.New("key backend away")
	}
	return k.Keyring.MAC(ctx, ref, label, data)
}

func (k *poolKeys) broken(v bool) { k.mu.Lock(); k.fail = v; k.mu.Unlock() }

func (k *poolKeys) DestroyOthers(ctx context.Context, keep keywrap.KeyRef) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fail {
		return errors.New("key backend away")
	}
	return k.Keyring.DestroyOthers(ctx, keep)
}

type poolEnv struct {
	*env
	keys   *poolKeys
	limits *store.Limits
	dir    string
}

func openPoolLimits(t *testing.T, dir string, kw keywrap.KeyWrapper, newKey bool) *store.Limits {
	t.Helper()
	path := filepath.Join(dir, "limits.db")
	_, err := os.Stat(path)
	l, err := store.OpenLimits(context.Background(), store.LimitsOptions{Path: path, KeyWrapper: kw, NewKey: newKey, Create: err != nil})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func openPoolStore(t *testing.T, dir, workspace string, kw keywrap.KeyWrapper) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kw,
		Workspace: workspace, BrokerGroup: group, Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// reopen starts the pool's broker again: nothing is left in memory.
func (p *poolEnv) reopen(newKey bool, opts ...func(*state.Config)) {
	t := p.t.(*testing.T)
	t.Helper()
	if err := errors.Join(p.store.Close(), p.limits.Close()); err != nil {
		t.Fatal(err)
	}
	p.limits = openPoolLimits(t, p.dir, p.keys, newKey)
	st := openPoolStore(t, p.dir, workspace, p.keys)
	p.env = newEnv(t, append(opts, func(c *state.Config) { c.Store, c.Limits = st, p.limits })...)
	p.prober.set(theToken, theAccount)
}

func newPool(t *testing.T) *poolEnv {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	p := &poolEnv{keys: &poolKeys{Keyring: kr}, dir: dir}
	p.limits = openPoolLimits(t, dir, p.keys, false)
	st := openPoolStore(t, dir, workspace, p.keys)
	p.env = newEnv(t, func(c *state.Config) { c.Store, c.Limits = st, p.limits })
	p.openCap()
	p.prober.set(theToken, theAccount)
	return p
}

// openCap lets the gateway connect accounts with all that wide allows, so that only the account's limits and locks narrow them.
func (p *poolEnv) openCap() {
	p.t.Helper()
	if _, err := p.st.LocalEditSettings(context.Background(), func(s *brokerlocal.BrokerSettings) bool { s.CreationCap = wide(); return true }); err != nil {
		p.t.Fatal(err)
	}
}

// add creates a connection on the host, with a wide ceiling unless edit changes it.
func (p *poolEnv) add(edit func(*brokerlocal.Ceiling)) string {
	p.t.Helper()
	c := wide()
	if edit != nil {
		edit(&c)
	}
	rec, err := p.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c})
	if err != nil {
		p.t.Fatal(err)
	}
	return rec.ID
}

// signIn commits a sign-in the gateway began and returns its generation.
func (p *poolEnv) signIn(con string) (uint64, error) {
	p.t.Helper()
	n, err := p.st.NewGeneration()
	if err != nil {
		p.t.Fatal(err)
	}
	_, err = p.st.CommitCredential(context.Background(), state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
		Kind: store.KindOAuth2, Secret: []byte(theToken), Source: state.SourceTunnel, Generation: n})
	return n, err
}

func (p *poolEnv) mustSignIn(con string) uint64 {
	p.t.Helper()
	n, err := p.signIn(con)
	if err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p *poolEnv) destroy(con string, n uint64) error {
	_, err := p.st.ExecCredential(context.Background(), grant.Grant{Con: con, Act: grant.Action{Slot: brokerlocal.SlotDefault}},
		&brokerv1.CredentialAction{Op: state.OpDestroy, Generation: n})
	return err
}

func (p *poolEnv) mustDestroy(con string, n uint64) {
	p.t.Helper()
	if err := p.destroy(con, n); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolEnv) access(con string) string {
	p.t.Helper()
	rec, ok, err := p.st.Record(con)
	if err != nil || !ok {
		p.t.Fatalf("record: %t, %v", ok, err)
	}
	return rec.Ceiling.Access
}

func (p *poolEnv) want(con, access, when string) {
	p.t.Helper()
	if got := p.access(con); got != access {
		p.t.Fatalf("%s: access %s, want %s", when, got, access)
	}
}

func (p *poolEnv) apply(con string, c brokerlocal.Ceiling) error {
	_, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{Ceiling: &c})
	return err
}

func readOnly(c *brokerlocal.Ceiling) { c.Access = brokerlocal.AccessRead }

func (p *poolEnv) names() store.AccountKeys {
	p.t.Helper()
	k, err := p.limits.Account(context.Background(), workspace, "github", "", theAccount)
	if err != nil {
		p.t.Fatal(err)
	}
	return k
}

// A compromised gateway destroys a narrow connection and connects the account again with more access, more than once.
func TestReconnectingKeepsTheLimit(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	n := p.mustSignIn(a)
	p.want(a, brokerlocal.AccessReadWrite, "before the narrowing")
	rec, _, _ := p.st.Record(a)
	readOnly(&rec.Ceiling)
	if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrow: %v", out)
	}
	last := a
	for range 2 {
		b := p.add(nil)
		if _, err := p.signIn(b); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
			t.Fatalf("a second connection to an account in use: %v", err)
		}
		p.mustDestroy(last, n)
		n = p.mustSignIn(b)
		p.want(b, brokerlocal.AccessRead, "reconnected")
		stored, err := p.st.Records()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range stored {
			if r.ID == b && r.Ceiling.Access != brokerlocal.AccessRead {
				t.Fatal("the stored record, which the gateway sees, promises more than the account may do")
			}
		}
		last = b
	}
	// Deleting the connection on the host frees the account, not its limit.
	if err := p.st.LocalDeleteConnection(context.Background(), last); err != nil {
		t.Fatal(err)
	}
	c := p.add(nil)
	p.mustSignIn(c)
	p.want(c, brokerlocal.AccessRead, "after the host deleted the connection")
	// The host widens, and only from then on the account may do more.
	if err := p.apply(c, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(c, brokerlocal.AccessReadWrite, "after the host widened")
}

// A connection that was destroyed no longer speaks for the account: not by a late narrowing, not by a mistaken widening,
// and it can't take the account back.
func TestDestroyedConnectionHasNoSay(t *testing.T) {
	p := newPool(t)
	a, b := p.add(readOnly), p.add(nil)
	p.mustDestroy(a, p.mustSignIn(a))
	p.mustSignIn(b)
	if err := p.apply(a, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessRead, "the old connection was widened")
	if err := p.apply(b, wide()); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(a, func() brokerlocal.Ceiling { c := wide(); readOnly(&c); return c }()); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessReadWrite, "the old connection was narrowed")
	if _, err := p.signIn(a); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
		t.Fatalf("the old connection signs in again: %v", err)
	}
}

// The host may let two connections share an account. What the gateway narrows on one then binds the other at its next
// call, and narrowing the other later in another way takes nothing back.
func TestSharedAccountHasOneLimit(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	yes := true
	if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{AllowSharedAccount: &yes}); err != nil {
		t.Fatal(err)
	}
	p.mustSignIn(a)
	p.mustSignIn(b)
	narrow := func(con string, edit func(*brokerlocal.Ceiling)) {
		t.Helper()
		rec, _, err := p.st.StoredRecord(con)
		if err != nil {
			t.Fatal(err)
		}
		edit(&rec.Ceiling)
		if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
			t.Fatalf("narrow: %v", out)
		}
	}
	narrow(a, readOnly)
	p.want(b, brokerlocal.AccessRead, "the other connection was narrowed")
	narrow(b, func(c *brokerlocal.Ceiling) { c.Raw = brokerlocal.TierDeny })
	for _, con := range []string{a, b} {
		rec, _, err := p.st.Record(con)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny {
			t.Errorf("access %s, raw %s: a limit of the shared account is gone", rec.Ceiling.Access, rec.Ceiling.Raw)
		}
	}
	// The host changes one field of the other connection, whose own ceiling still says more than the account may do.
	p.st.SetGatewayFileProtocol(grant.FileProtocol)
	hosts := []brokerlocal.FenceEntry{{Scheme: "https", Host: "files.example", PathPrefix: "/"}}
	if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{FileHosts: &hosts}); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessRead, "the host allowed a file host")
	if rec, _, err := p.st.Record(b); err != nil || len(rec.Ceiling.FileHosts) != 1 {
		t.Errorf("file hosts %v, %v: the host's change had no effect", rec.Ceiling.FileHosts, err)
	}
	// A lock on one of them holds for the account, so the host clears it before it widens the other.
	if _, _, err := p.st.SetLock(a, state.LockOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(b, wide()); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("widened past the account's lock: %v", err)
	}
	if _, err := p.st.ClearLock(a); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(b, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessReadWrite, "after the host widened")
}

// `ceiling apply --allow-changes` names four things, so on the account's limit it changes only these. What the host set there
// through another connection of the account stays, though this connection's own ceiling says more.
func TestAllowChangesKeepsTheAccountsOtherLimits(t *testing.T) {
	p := newPool(t)
	p.st.SetGatewayFileProtocol(grant.FileProtocol)
	a, b, c := p.add(nil), p.add(nil), p.add(nil)
	yes := true
	for _, con := range []string{b, c} {
		if _, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{AllowSharedAccount: &yes}); err != nil {
			t.Fatal(err)
		}
	}
	for _, con := range []string{a, b, c} {
		p.mustSignIn(con)
	}
	size := uint64(1 << 20)
	narrow := func(concurrency uint) brokerlocal.Ceiling {
		c := wide()
		c.Access, c.Raw, c.MCP, c.Ops = brokerlocal.AccessRead, brokerlocal.TierDeny, brokerlocal.TierDeny, []string{"github.issue.get"}
		c.Rate.RPS, c.Rate.Burst, c.Rate.Concurrency = 1, 1, concurrency
		c.RootPrincipals = []string{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
		c.Files, c.MaxFileBytes = brokerlocal.TierRead, &size
		return c
	}
	open := func(con string) error {
		_, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{AllowChanges: true})
		return err
	}
	used := func(con string) brokerlocal.Ceiling {
		t.Helper()
		rec, ok, err := p.st.Record(con)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return rec.Ceiling
	}

	if err := p.apply(a, narrow(2)); err != nil {
		t.Fatal(err)
	}
	if err := open(b); err != nil {
		t.Fatal(err)
	}
	want := narrow(2)
	want.Access, want.Raw, want.MCP, want.Files = brokerlocal.AccessReadWrite, brokerlocal.TierAllow, brokerlocal.TierAllow, brokerlocal.TierAllow
	if got := used(b); !reflect.DeepEqual(got, want) {
		t.Errorf("opened: %+v\nwant %+v", got, want)
	}

	// A connection without a second slot gets no uploads, and opens none for the account's others.
	if err := open(a); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(b, narrow(1)); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(c, narrow(2)); err != nil {
		t.Fatal(err)
	}
	if err := open(b); err != nil {
		t.Fatal(err)
	}
	if got := used(a); got.Access != brokerlocal.AccessReadWrite || got.Files != brokerlocal.TierRead {
		t.Errorf("a after b was opened: access %s, files %q", got.Access, got.Files)
	}

	// The account's lock still holds.
	if err := p.apply(a, narrow(2)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.st.SetLock(a, state.LockOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := open(b); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Errorf("opened past the account's lock: %v", err)
	}
}

// While files are off, the account's limit may hold a size of the host's, which stays when files open, or one the gateway
// staged on the connection the limit began with, which mustn't pass the host's cap.
func TestAllowChangesTakesTheSmallerFileSize(t *testing.T) {
	const small, limit, large = 1 << 20, 5 << 20, 50 << 20
	for _, tc := range []struct{ had, want uint64 }{{small, small}, {large, limit}, {0, limit}} {
		p := newPool(t)
		p.st.SetGatewayFileProtocol(grant.FileProtocol)
		if _, err := p.st.LocalEditSettings(context.Background(), func(b *brokerlocal.BrokerSettings) bool {
			b.CreationCap.Files, b.CreationCap.MaxFileBytes = brokerlocal.TierRead, new(uint64(limit))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		off := func(c *brokerlocal.Ceiling) {
			c.Files, c.MaxFileBytes = brokerlocal.TierDeny, nil
			if tc.had != 0 {
				c.MaxFileBytes = new(tc.had)
			}
		}
		a, b := p.add(off), p.add(nil)
		yes := true
		if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{AllowSharedAccount: &yes}); err != nil {
			t.Fatal(err)
		}
		p.mustSignIn(a)
		p.mustSignIn(b)
		if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{AllowChanges: true}); err != nil {
			t.Fatal(err)
		}
		rec, ok, err := p.st.Record(b)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if c := rec.Ceiling; c.Files != brokerlocal.TierAllow || c.MaxFileBytes == nil || *c.MaxFileBytes != tc.want {
			t.Errorf("with %d before: files %q, size %v; want %d", tc.had, c.Files, c.MaxFileBytes, tc.want)
		}
	}
}

// A lock is a promise about the account. It mustn't end with the connection it was set on.
func TestLockStaysWithTheAccount(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	n := p.mustSignIn(a)
	if _, _, err := p.st.SetLock(a, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, n)
	n = p.mustSignIn(b)
	p.want(b, brokerlocal.AccessRead, "reconnected")
	if err := p.apply(b, wide()); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("widening a locked account: %v", err)
	}
	if _, _, err := p.st.SetLock(b, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(b, n)
	c := p.add(nil)
	if _, err := p.signIn(c); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("a fully locked account signed in over the tunnel: %v", err)
	}
	if _, err := p.st.LocalSetCredential(context.Background(), state.Commit{Connection: c, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(theToken)}); err != nil {
		t.Fatalf("the host sets it: %v", err)
	}
	if _, err := p.st.ClearLock(c); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(c, wide()); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("widened past the locks of the account's other connections: %v", err)
	}
	if ok, err := p.st.ClearAccountLock(c); err != nil || !ok {
		t.Fatalf("clear the account's lock: %t, %v", ok, err)
	}
	if err := p.apply(c, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(c, brokerlocal.AccessReadWrite, "unlocked and widened")
}

// A lock set before the first sign-in names no account yet. The sign-in ties it to one.
func TestLockFromBeforeTheSignIn(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	if _, _, err := p.st.SetLock(a, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, p.mustSignIn(a))
	p.mustSignIn(b)
	if err := p.apply(b, wide()); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("widening a locked account: %v", err)
	}
}

// The host's limit binds a connection that already works, in every workspace, and leaves the record as it is.
func TestHostLimitBindsAWorkingConnection(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	p.mustSignIn(a)

	const otherWorkspace = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	st := openPoolStore(t, t.TempDir(), otherWorkspace, p.keys)
	other := &poolEnv{keys: p.keys, limits: p.limits,
		env: newEnv(t, func(c *state.Config) { c.Store, c.Limits, c.Workspace = st, p.limits, otherWorkspace })}
	other.openCap()
	other.prober.set(theToken, theAccount)
	o := other.add(nil)
	other.mustSignIn(o)

	limit := wide()
	readOnly(&limit)
	if err := p.limits.SetHost(p.names(), limit); err != nil {
		t.Fatal(err)
	}
	p.want(a, brokerlocal.AccessRead, "host limit")
	other.want(o, brokerlocal.AccessRead, "host limit, other workspace")
	if err := p.apply(a, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(a, brokerlocal.AccessRead, "a wider connection under the host limit")
	if err := p.limits.ClearHost(p.names()); err != nil {
		t.Fatal(err)
	}
	p.want(a, brokerlocal.AccessReadWrite, "host limit cleared")

	// A workspace's own limit says nothing about another workspace.
	if err := p.apply(a, limit); err != nil {
		t.Fatal(err)
	}
	other.want(o, brokerlocal.AccessReadWrite, "another workspace's limit")
}

// Two sign-ins for one account at once: one gets it, and the narrower one's limit isn't lost whichever wins.
func TestConcurrentSignInsKeepOneLimit(t *testing.T) {
	for range 10 {
		p := newPool(t)
		first := p.add(readOnly)
		p.mustDestroy(first, p.mustSignIn(first))
		cons := []string{p.add(nil), p.add(nil)}
		errs := make([]error, len(cons))
		var wg sync.WaitGroup
		for i, con := range cons {
			wg.Go(func() { _, errs[i] = p.signIn(con) })
		}
		wg.Wait()
		won := 0
		for i, err := range errs {
			switch {
			case err == nil:
				won++
				p.want(cons[i], brokerlocal.AccessRead, "the winner")
			case state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere:
				t.Fatal(err)
			}
		}
		if won != 1 {
			t.Fatalf("%d connections got the account", won)
		}
	}
}

// While a key of the account's old credential may still exist, the account isn't given to another connection.
func TestAccountWaitsForTheDestruction(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	n := p.mustSignIn(a)
	p.keys.broken(true)
	if err := p.destroy(a, n); err == nil {
		t.Fatal("a destruction that didn't happen was confirmed")
	}
	for _, con := range []string{a, b} { // the connection itself has to wait too
		if _, err := p.signIn(con); state.Code(err) != grant.RefusalStoreUnavailable {
			t.Fatalf("sign-in before the destruction: %v", err)
		}
	}
	p.keys.broken(false)
	p.mustSignIn(b)
}

// Limits are stored under a keyed hash that can't be computed again without the account, so a new key must leave the old
// ones usable.
func TestNewKeyLosesNoLimit(t *testing.T) {
	p := newPool(t)
	a := p.add(readOnly)
	p.mustDestroy(a, p.mustSignIn(a))
	host := wide()
	host.Raw = brokerlocal.TierDeny
	if err := p.limits.SetHost(p.names(), host); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		p.reopen(true)
		b := p.add(nil)
		n := p.mustSignIn(b)
		rec, _, err := p.st.Record(b)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny {
			t.Fatalf("access %s, raw %s after a new key: a limit was lost", rec.Ceiling.Access, rec.Ceiling.Raw)
		}
		p.mustDestroy(b, n)
	}
	if err := p.limits.ClearHost(p.names()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := p.limits.Host(p.names()); ok || err != nil {
		t.Fatalf("a cleared host limit is still found: %v", err)
	}
}

// Limits that can't be read allow nothing, but a customer's deletion doesn't wait for them.
func TestUnreadableLimits(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	n := p.mustSignIn(a)
	if err := p.limits.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.st.Record(a); err == nil {
		t.Fatal("a connection is usable without its account's limits")
	}
	var rec brokerlocal.ConnectionRecord
	recs, err := p.st.Records()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.ID == a {
			rec = r
		}
	}
	rec.Status = brokerlocal.StatusDisabled
	if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("disable: %v", out)
	}
	if _, _, err := p.st.Record(a); err != nil {
		t.Fatalf("a disabled record: %v", err)
	}
	p.mustDestroy(a, n)
}

const usrA, usrB, usrC = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "usr_cccccccccccccccccccccccccc"

func only(who ...string) func(*brokerlocal.Ceiling) {
	return func(c *brokerlocal.Ceiling) { c.RootPrincipals = who }
}

// A ceiling can't say "nobody", so limits for different people must stop the connection instead of dropping one.
func TestLimitsForDifferentPeople(t *testing.T) {
	p := newPool(t)
	a, b := p.add(only(usrA)), p.add(only(usrB))
	n := p.mustSignIn(a)
	host := wide()
	only(usrB)(&host)
	if err := p.limits.SetHost(p.names(), host); err != nil {
		t.Fatal(err)
	}
	if rec, _, err := p.st.Record(a); err != nil || rec.Status != brokerlocal.StatusDisabled {
		t.Fatalf("status %q, %v: want a record that allows nothing", rec.Status, err)
	}
	p.mustDestroy(a, n)
	if _, err := p.signIn(b); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("another person's sign-in to an account limited to others: %v", err)
	}
}

func TestPoolNeedsItsLimits(t *testing.T) {
	p := newPool(t)
	c := state.Config{Store: p.store, Manifests: p.ms, Workspace: workspace, BrokerID: broker, Prober: p.prober, Signer: idSign}
	if _, err := state.New(context.Background(), c); err == nil {
		t.Fatal("a pool's store without account limits was accepted")
	}
	c.Store, c.Limits = newEnv(t).store, p.limits
	if _, err := state.New(context.Background(), c); err == nil {
		t.Fatal("an ordinary store with a pool's limits was accepted")
	}
}
