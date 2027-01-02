package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	poolcases "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/netguard"
)

// TestPoolConformance runs the pool as its host does against the cases that every pool must pass.
func TestPoolConformance(t *testing.T) {
	poolcases.RunPool(t, func(t *testing.T, g poolcases.PoolGateway) poolcases.PoolTarget {
		h := newPoolHost(t, g)
		h.ok("pool", "managing-app", "allow", g.App)
		if g.Ordinary {
			h.ok("pool", "ordinary", "allow")
		}
		h.start(t)
		return poolcases.PoolTarget{Stop: h.stop, Start: h.start, Connect: h.connect, SignIn: h.signIn, Holds: h.holds, Gone: h.gone}
	})
}

// testPool is a pool's folder and the process that runs it.
type testPool struct {
	t    testing.TB
	dir  string
	opts options
	pool *poolHost
	end  context.CancelFunc
	done chan error
	cons int // connections made by connected
}

// newPoolHost sets a pool up. It doesn't run yet.
func newPoolHost(t testing.TB, g poolcases.PoolGateway) *testPool {
	t.Helper()
	root, err := os.MkdirTemp("", "kp") // a short path: the control socket's may not be long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	h := &testPool{t: t, dir: filepath.Join(root, "p"), opts: options{gatewayRoots: g.RootCAs, log: slog.New(slog.DiscardHandler),
		dialer: &netguard.Dialer{Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no service in this test")
		}},
		minBackoff: 10 * time.Millisecond, maxBackoff: 50 * time.Millisecond, joinPoll: 10 * time.Millisecond}}
	out := h.ok("pool", "setup", "--gateway", g.URL, "--token", g.Token, "--gateway-identity", gatewayid.Fingerprint(g.Identity),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(g.TrustBundleHash))
	// No page lists a pool that waits, so its host is told the command, with what it needs.
	if !regexp.MustCompile(`kelso-gateway admin broker-pools approve --pool brk_[a-z2-7]+ --sas \S+\n`).MatchString(out) || strings.Contains(out, "open Brokers") {
		t.Fatalf("setup doesn't say how the pool is approved:\n%s", out)
	}
	t.Cleanup(func() {
		if h.end != nil {
			h.stop(t)
		}
	})
	return h
}

func (h *testPool) cmd(args ...string) (string, error) {
	var out, errs bytes.Buffer
	e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errs, opts: h.opts, getenv: func(string) string { return "" }}
	if code := cli(context.Background(), append([]string{"--state-dir", h.dir}, args...), e); code != 0 {
		return out.String(), errors.New(errs.String())
	}
	return out.String(), nil
}

func (h *testPool) ok(args ...string) string {
	h.t.Helper()
	out, err := h.cmd(args...)
	if err != nil {
		h.t.Fatalf("kelso-broker %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func (h *testPool) start(t testing.TB) {
	t.Helper()
	started, done := make(chan *poolHost, 1), make(chan error, 1)
	opts := h.opts
	opts.poolStarted = func(p *poolHost) { started <- p }
	ctx, end := context.WithCancel(context.Background())
	h.end, h.done = end, done
	go func() { done <- poolRun(ctx, h.dir, opts) }()
	select {
	case h.pool = <-started:
	case err := <-done:
		end()
		h.end = nil
		t.Fatalf("pool run: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the pool doesn't start")
	}
}

func (h *testPool) stop(t testing.TB) {
	t.Helper()
	h.end()
	h.end = nil
	select {
	case err := <-h.done:
		if err != nil {
			t.Errorf("pool run: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the pool doesn't stop")
	}
}

// inUse returns the broker of a store, nil while the store isn't in use.
func (h *testPool) inUse(workspace string) *app {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	return h.pool.apps[workspace]
}

func (h *testPool) connect(t testing.TB, workspace string, slots map[string][]string) {
	t.Helper()
	a := h.inUse(workspace)
	if a == nil {
		t.Fatal("the store isn't in use")
	}
	if err := a.st.Update(func(tx *store.Tx) error {
		for con, names := range slots {
			r := brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: con, Connector: "github", Major: 1, Slots: names, Scope: "shared", Status: "active",
				Fence: map[string][]brokerlocal.FenceEntry{}, Ceiling: brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: "deny", MCP: "deny",
					Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}}
			for _, slot := range names {
				r.Fence[slot] = []brokerlocal.FenceEntry{{Scheme: "https", Host: "service.invalid", PathPrefix: "/"}}
			}
			if err := tx.PutRecord(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (h *testPool) signIn(t testing.TB, workspace, connection, slot string) uint64 {
	t.Helper()
	a := h.inUse(workspace)
	if a == nil {
		t.Fatal("the store isn't in use")
	}
	if _, ok, err := a.state.Record(connection); err != nil {
		t.Fatal(err)
	} else if !ok {
		h.connect(t, workspace, map[string][]string{connection: {"default", "stream"}})
	}
	n, err := a.st.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.st.CommitRotated(context.Background(), store.Credential{Connection: connection, Slot: slot, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("not a real token of " + connection)), Generation: n}, 0); err != nil {
		t.Fatal(err)
	}
	return n
}

func (h *testPool) holds(t testing.TB, workspace, connection, slot string) bool {
	t.Helper()
	if a := h.inUse(workspace); a != nil {
		_, err := a.st.Credential(context.Background(), connection, slot)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	// It is open but opens no credential, so this looks into a copy of the file.
	b, err := os.ReadFile(filepath.Join(h.dir, storesDir, workspace, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: a folder of this test alone
		t.Fatal(err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var there bool
	_ = db.View(func(tx *bolt.Tx) error {
		there = tx.Bucket([]byte("credentials")).Get([]byte(connection+"\x00"+slot)) != nil
		return nil
	})
	return there && len(h.keys(t, workspace)) > 0
}

// keys returns the store's keys that the keyring's file has.
func (h *testPool) keys(t testing.TB, workspace string) []keywrap.KeyRef {
	t.Helper()
	kr, err := localfile.New(filepath.Join(h.dir, keyringFile))
	if err != nil {
		t.Fatal(err)
	}
	e, ok, err := h.pool.reg.Get(workspace)
	if err != nil || !ok {
		t.Fatalf("the register doesn't know the store: %v", err)
	}
	return slices.Concat(kr.Versions(keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential), kr.Versions(keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeMAC))
}

func (h *testPool) gone(t testing.TB, workspace string) bool {
	t.Helper()
	e, ok, err := h.pool.reg.Get(workspace)
	if err != nil {
		t.Fatal(err)
	}
	return ok && e.State == pool.Removed && !exists(filepath.Join(h.dir, storesDir, workspace)) && len(h.keys(t, workspace)) == 0
}

// newPool is a pool beside a gateway that answers by itself. app may have stores in it once a workspace wants one.
func newPool(t *testing.T) (*poolcases.Fake, *testPool) {
	t.Helper()
	f := poolcases.Start(t)
	h := newPoolHost(t, f.PoolGateway(t))
	h.ok("pool", "limits", "set", "--free-mib", "0", "--per-store-mib", "0") // how full this machine's disk is doesn't matter here
	return f, h
}

func (h *testPool) status() poolStatusJSON {
	h.t.Helper()
	var s poolStatusJSON
	if err := json.Unmarshal([]byte(h.ok("pool", "status")), &s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for limit := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("never: " + what)
		}
	}
}

// want makes a workspace whose store the pool holds and uses.
func (h *testPool) want(t *testing.T, f *poolcases.Fake) (workspace string) {
	t.Helper()
	workspace, app := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", app)
	h.tunnelOf(t, workspace)
	return workspace
}

func (h *testPool) tunnelOf(t *testing.T, workspace string) {
	t.Helper()
	eventually(t, "a tunnel of "+workspace, func() bool {
		a := h.inUse(workspace)
		if a == nil {
			return false
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.client != nil && a.client.Connected()
	})
}

// Ordinary workspaces that the running pool refused get their store as soon as the host allows them, as an app's do.
func TestOrdinaryWorkspacesThatWaitedGetAStore(t *testing.T) {
	f, h := newPool(t)
	var logs syncBuffer
	h.opts.log = slog.New(slog.NewTextHandler(&logs, nil))
	h.start(t)
	workspace, _ := f.Want(t, false)
	eventually(t, "the refusal of an ordinary workspace", func() bool { return bytes.Contains(logs.Bytes(), []byte(workspace)) })
	if out := h.ok("pool", "ordinary", "allow"); !strings.Contains(out, waitedText) {
		t.Errorf("it doesn't say that workspaces waited: %s", out)
	}
	h.tunnelOf(t, workspace)
}

func TestPoolOnItsHost(t *testing.T) {
	f, h := newPool(t)
	if s := h.status(); s.Running || s.Ordinary || len(s.ManagingApps) != 0 || len(s.Stores) != 0 {
		t.Fatalf("a new pool: %+v", s)
	}
	refused := func(why string, args ...string) {
		t.Helper()
		if out, err := h.cmd(args...); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %q %v, want %q", strings.Join(args, " "), out, err, why)
		}
	}
	// A broker's commands don't take the pool's folder for a broker's, running or not.
	brokers := func() {
		t.Helper()
		for _, args := range [][]string{{"run"}, {"status"}, {"connection", "list"}, {"join", "--gateway", "https://gateway.invalid", "--token", "kelso_join_a_b",
			"--gateway-identity", gatewayid.Fingerprint(make([]byte, 32)), "--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(make([]byte, 32))}} {
			refused("broker pool", args...)
		}
	}
	brokers()
	refused("running pool", "pool", "store", "accept", "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	refused("invalid", "pool", "managing-app", "allow", "app_x")

	h.start(t)
	brokers()
	if err := poolRun(context.Background(), h.dir, h.opts); !errors.Is(err, errDaemonRunning) {
		t.Errorf("a second pool on the same folder: %v, want errDaemonRunning", err)
	}
	workspace, app := f.Want(t, true)
	eventually(t, "the refusal of an app that the host doesn't allow", func() bool { return h.pool.pool.Connected() })
	if s := h.status(); len(s.Stores) != 0 || !s.Running {
		t.Fatalf("a store for an app that the host doesn't allow: %+v", s)
	}
	h.ok("pool", "managing-app", "allow", app) // the workspace gets its store without a new connection of the pool
	h.tunnelOf(t, workspace)
	eventually(t, "the store in use", func() bool {
		s := h.status()
		return len(s.Stores) == 1 && s.Stores[0].InUse && s.Stores[0].Workspace == workspace && s.Stores[0].App == app
	})
	// The store's folder takes a broker's commands, with its own state.
	store := *h
	store.dir = filepath.Join(h.dir, storesDir, workspace)
	if out := store.ok("status"); !strings.Contains(out, workspace) || !strings.Contains(out, `"connected": true`) {
		t.Errorf("status of the store: %s", out)
	}
	if out := store.ok("connection", "add", "--connector", "github"); !strings.Contains(out, "con_") {
		t.Errorf("connection add: %s", out)
	}
	if _, err := store.cmd("trust", "repin", "--gateway-identity", gatewayid.Fingerprint(make([]byte, 32))); err == nil {
		t.Error("one store alone may trust another gateway")
	}
	h.stop(t)
	for _, args := range [][]string{{"connection", "list"}, {"run"}, {"status"}} {
		if _, err := store.cmd(args...); err == nil || !strings.Contains(err.Error(), "running pool") {
			t.Errorf("%v in the store of a pool that doesn't run: %v", args, err)
		}
	}
	if s := h.status(); s.Running || len(s.Stores) != 1 || s.Stores[0].State != "bound" {
		t.Errorf("status without the pool: %+v", s)
	}
}

// A pool's setup makes its files once. A broker's folder never becomes a pool's.
func TestPoolSetup(t *testing.T) {
	f := poolcases.Start(t)
	g := f.PoolGateway(t)
	h := newPoolHost(t, g)
	setup := func(more ...string) error {
		g := f.PoolGateway(t)
		_, err := h.cmd(append([]string{"pool", "setup", "--gateway", g.URL, "--token", g.Token, "--gateway-identity", gatewayid.Fingerprint(g.Identity),
			"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(g.TrustBundleHash)}, more...)...)
		return err
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(h.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keyring := read(keyringFile)
	if err := setup(); err == nil {
		t.Error("a second setup without --rejoin")
	}
	// It broke off before its last file.
	for _, name := range []string{configFile, registerFile} {
		if err := os.Remove(filepath.Join(h.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h.dir, registerNewFile), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setup(); err != nil {
		t.Fatalf("after one that broke off: %v", err)
	}
	h.start(t)
	if err := setup("--rejoin"); err == nil {
		t.Error("a setup while the pool runs")
	}
	h.stop(t)
	if err := setup("--rejoin"); err != nil {
		t.Fatalf("again: %v", err)
	}
	if !bytes.Equal(keyring, read(keyringFile)) {
		t.Error("a repeated setup changed the keys")
	}
	for _, name := range []string{limitsFile, keyringFile, registerFile} {
		path := filepath.Join(h.dir, name)
		if err := os.Rename(path, path+".away"); err != nil {
			t.Fatal(err)
		}
		if err := poolRun(context.Background(), h.dir, h.opts); err == nil {
			t.Errorf("the pool runs without %s", name)
		}
		if exists(path) {
			t.Errorf("a new %s", name)
		}
		if name != registerFile { // this one alone a setup may make again, for stores that the host then takes in
			if err := setup("--rejoin"); err == nil || exists(path) {
				t.Errorf("a setup makes %s anew beside the register (%v)", name, err)
			}
		}
		if err := os.Rename(path+".away", path); err != nil {
			t.Fatal(err)
		}
	}
	id, err := tunnel.LoadIdentity(filepath.Join(h.dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	f.Revoke(id.BrokerID())
	if err := setup("--rejoin"); err == nil || !strings.Contains(err.Error(), tunnel.ErrPoolRevoked.Error()) {
		t.Errorf("a revoked pool: %v", err)
	}
	if !bytes.Equal(keyring, read(keyringFile)) {
		t.Error("the refused setup changed the keys")
	}
}

func TestBrokersFolderNeverBecomesAPools(t *testing.T) {
	b := newHost(t)
	b.join()
	g := poolcases.Start(t).PoolGateway(t)
	_, errs, code := b.cmd("", "pool", "setup", "--rejoin", "--gateway", g.URL, "--token", g.Token, "--gateway-identity", gatewayid.Fingerprint(g.Identity),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(g.TrustBundleHash))
	if code == 0 || !strings.Contains(errs, "folder of its own") {
		t.Errorf("exit %d: %s", code, errs)
	}
	for _, args := range [][]string{{"pool", "run"}, {"pool", "status"}, {"pool", "ordinary", "allow"}} {
		if _, errs, code := b.cmd("", args...); code == 0 || !strings.Contains(errs, "no broker pool") {
			t.Errorf("%v: exit %d: %s", args, code, errs)
		}
	}
	for _, name := range []string{registerFile, limitsFile, storesDir, poolBundleFile, keyringFile + ".lock"} {
		if exists(filepath.Join(b.dir, name)) {
			t.Errorf("a broker's folder has %s", name)
		}
	}
}

// What the gateway ordered while the pool was down is in the store's change log, as if it had come to a store in use.
// A join that waits for its approval has registered its key already. A pool that went on with it would share the key with an
// ordinary broker, and a broker with a pool.
func TestAnUnfinishedJoinKeepsItsKey(t *testing.T) {
	f := poolcases.Start(t)
	g := f.PoolGateway(t)
	args := func(token string) []string {
		return []string{"--gateway", g.URL, "--token", token, "--gateway-identity", gatewayid.Fingerprint(g.Identity),
			"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(g.TrustBundleHash)}
	}
	for name, pool := range map[string]bool{"a broker's": false, "a pool's": true} {
		b := newHost(t)
		b.opts.gatewayRoots = g.RootCAs
		id, err := tunnel.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(id.Save(context.Background(), filepath.Join(b.dir, identityFile), nil), savePendingJoin(b.dir, pendingJoin{V: 1, Gateway: g.URL,
			GatewayIdentity: gatewayid.Fingerprint(g.Identity), Token: tunneltest.JoinToken, TokenID: tunneltest.JoinTokenID, Pool: pool,
			TrustBundleHash: base64.RawURLEncoding.EncodeToString(g.TrustBundleHash)})); err != nil {
			t.Fatal(err)
		}
		cmd, want := []string{"pool", "setup"}, "folder of its own"
		if pool {
			cmd, want = []string{"join"}, "holds a broker pool"
		}
		if out, errs, code := b.cmd("", append(cmd, args(g.Token)...)...); code == 0 || !strings.Contains(errs, want) || strings.Contains(out, id.BrokerID()) {
			t.Errorf("%s unfinished join: %v: exit %d\n%s%s", name, cmd, code, out, errs)
		}
	}
}

func TestOrderWhileThePoolWasDownIsWrittenDown(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace := h.want(t, f)
	const con = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	n := h.signIn(t, workspace, con, "default")
	h.stop(t)
	if err := f.Order(t, workspace, con, "default", n); err != nil {
		t.Fatal(err)
	}
	h.start(t)
	h.tunnelOf(t, workspace)
	if h.holds(t, workspace, con, "default") {
		t.Fatal("the credential is still there")
	}
	store := *h
	store.dir = filepath.Join(h.dir, storesDir, workspace)
	if out := store.ok("state", "log"); strings.Count(out, `"destroy"`) != 1 || !strings.Contains(out, con) {
		t.Errorf("the change log doesn't say once what went: %s", out)
	}
}

// All stores follow when the host trusts another gateway identity, and the next start does too.
func TestPoolRepin(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace := h.want(t, f)
	other := gatewayid.Fingerprint(bytes.Repeat([]byte{7}, 32))
	h.ok("pool", "repin", "--gateway-identity", other)
	if s := h.status(); s.GatewayIdentity != other {
		t.Errorf("the pool trusts %s", s.GatewayIdentity)
	}
	if got := gatewayid.Fingerprint(h.inUse(workspace).gw.Pinned()); got != other {
		t.Errorf("the store trusts %s", got)
	}
	eventually(t, "the end of what trusts the old one", func() bool { return !h.pool.pool.Connected() && !h.status().Stores[0].InUse })
	h.stop(t)
	h.ok("pool", "repin", "--gateway-identity", gatewayid.Fingerprint(f.PoolGateway(t).Identity))
	h.start(t)
	h.tunnelOf(t, workspace)
}

// A store has no way to join again. When a grant key was revoked while its pool was off, the pool's host has it trust the present ones,
// and it keeps what it holds.
func TestPoolRepinGrantKeys(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace := h.want(t, f)
	const con = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h.signIn(t, workspace, con, "default")
	h.stop(t)
	if out, err := h.cmd("pool", "repin", "--grant-keys"); err == nil || !strings.Contains(err.Error()+out, "running pool") {
		t.Errorf("without a running pool: %v %s", err, out)
	}
	bundle := f.NewGrantKeys(t, workspace)
	_, want, err := grant.DecodeTrustBundle(bundle, grant.TrustBundleHash(bundle))
	if err != nil {
		t.Fatal(err)
	}
	trusts := func() bool {
		a := h.inUse(workspace)
		if a == nil {
			return false
		}
		have := a.keys.Keyset().Keys
		return len(have) == 1 && bytes.Equal(have[0].Pub, want.Keys[0].Pub)
	}
	h.start(t)
	h.tunnelOf(t, workspace)
	if trusts() {
		t.Fatal("the store trusts keys that nothing it knows signed")
	}
	h.ok("pool", "repin", "--grant-keys")
	eventually(t, "the store to trust the new keys", trusts)
	h.tunnelOf(t, workspace)
	if !h.holds(t, workspace, con, "default") {
		t.Error("the credential is gone")
	}
	h.stop(t)
	h.start(t)
	h.tunnelOf(t, workspace)
	if !trusts() {
		t.Error("the store trusts the old keys after a restart")
	}
}

// hangingKeys is a key backend that stops answering.
type hangingKeys struct {
	pool.Backend
	hang chan struct{}
}

func (k hangingKeys) Rotate(ctx context.Context, ws keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	<-k.hang
	return k.Backend.Rotate(ctx, ws, p)
}

// A pool whose key backend hangs gives up, and keeps its lock: the write may still come, so no other process may begin.
func TestStuckPoolKeepsItsLock(t *testing.T) {
	f, h := newPool(t)
	_, app := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", app)
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	h.opts.poolKeys = func(k *localfile.Keyring) pool.Backend { return hangingKeys{k, hang} }
	h.opts.poolStuck = 100 * time.Millisecond
	h.start(t)
	h.end = nil
	select {
	case err := <-h.done:
		if !errors.Is(err, pool.ErrStuck) {
			t.Fatalf("%v, want ErrStuck", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the pool goes on")
	}
	ctx, end := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer end()
	if unlock, err := localfile.Lock(ctx, filepath.Join(h.dir, keyringFile), nil); err == nil {
		unlock()
		t.Error("the lock is free while the write may still come")
	}
}

// A pool's setup knows no managing app yet, so it says where --allow-changes belongs in a pool.
func TestPoolSetupRefusesAllowChanges(t *testing.T) {
	h := newHost(t)
	for _, flag := range []string{"--allow-changes", "-allow-changes=true"} {
		if _, errs, code := h.cmd("", "pool", "setup", flag); code == 0 || !strings.Contains(errs, "managing-app allow APP --allow-changes") || !strings.Contains(errs, "settings apply") {
			t.Errorf("%s: exit %d: %s", flag, code, errs)
		}
	}
	if exists(filepath.Join(h.dir, identityFile)) {
		t.Error("a refused setup left an identity")
	}
}
