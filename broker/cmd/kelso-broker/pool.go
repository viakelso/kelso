package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/netguard"
)

// Files of a broker pool's folder, beside broker.json, identity.json, certificate.der and keyring (config.go). Each store has
// its own folder in stores/ (internal/pool).
const (
	limitsFile      = "limits.db"
	registerFile    = "pool.db"
	poolBundleFile  = "trust-bundle"
	storesDir       = "stores"
	storeEnrolment  = "enrolment.json" // in a store's folder
	registerNewFile = registerFile + ".new"
)

var (
	errIsPool    = errors.New("this folder holds a broker pool: use kelso-broker pool, or name a store's folder with --state-dir")
	errNoPool    = errors.New("this folder holds no broker pool: run kelso-broker pool setup first")
	errPoolStore = errors.New("this folder is a store of a broker pool: its commands need the running pool (kelso-broker pool run)")
)

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// checkPoolFolder keeps a pool and a broker out of each other's folder.
func checkPoolFolder(dir string, wantPool bool) error {
	isPool := exists(filepath.Join(dir, registerFile)) || exists(filepath.Join(dir, storesDir))
	isBroker := exists(filepath.Join(dir, storeFile))
	if cfg, err := loadConfig(dir); err == nil {
		isPool, isBroker = isPool || cfg.Pool, isBroker || !cfg.Pool
	}
	if p, ok := loadPendingJoin(dir); ok { // the gateway may know the key already
		isPool, isBroker = isPool || p.Pool, isBroker || !p.Pool
	}
	if !isPool && exists(filepath.Join(dir, identityFile)) && !exists(filepath.Join(dir, limitsFile)) {
		isBroker = true // whose key it is isn't said, and a pool takes no broker's
	}
	switch {
	case exists(filepath.Join(dir, storeEnrolment)):
		return errPoolStore
	case isPool && !wantPool:
		return errIsPool
	case isBroker && wantPool:
		return errors.New("this folder holds a broker: a pool needs a folder of its own")
	}
	return nil
}

// lockPool takes the lock of the pool's keyring, which whoever changes the pool's files holds from before it reads them. It
// waits for another process, but not for a pool that runs: that one keeps the lock until it ends (errDaemonRunning).
func lockPool(ctx context.Context, dir string, log *slog.Logger) (unlock func(), err error) {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	unlock, err = localfile.Lock(ctx, filepath.Join(dir, keyringFile), func() {
		log.Warn("another kelso-broker process uses this pool; waiting for it", "folder", dir)
		go func() {
			for ctx.Err() == nil {
				if c, err := dialControl(ctx, dir); err == nil {
					_ = c.Close()
					stop(errDaemonRunning)
					return
				}
				select {
				case <-ctx.Done():
				case <-time.After(storeRetry):
				}
			}
		}()
	})
	if err != nil && errors.Is(context.Cause(ctx), errDaemonRunning) {
		return nil, errDaemonRunning
	}
	return unlock, err
}

func poolLog(opts options) *slog.Logger {
	if opts.log != nil {
		return opts.log
	}
	return slog.New(slog.NewTextHandler(os.Stderr, nil))
}

// initPool makes what a pool needs besides its registration. It can be repeated. The register comes last: once it is there,
// nothing here makes a file anew that is missing, because the stores need the old one.
func initPool(ctx context.Context, dir string, id *tunnel.Identity, opts options, trustBundle []byte) error {
	unlock, err := lockPool(ctx, dir, poolLog(opts))
	if err != nil {
		return err
	}
	defer unlock()
	kp, rp := filepath.Join(dir, keyringFile), filepath.Join(dir, registerFile)
	isNew := !exists(rp)
	if isNew && !exists(kp) {
		if err := localfile.Create(kp); err != nil {
			return err
		}
	}
	kr, err := localfile.New(kp)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	lo := store.LimitsOptions{Path: filepath.Join(dir, limitsFile), KeyWrapper: kr}
	limits, err := store.OpenLimits(ctx, lo)
	if isNew && errors.Is(err, store.ErrNoLimits) {
		lo.Create = true
		limits, err = store.OpenLimits(ctx, lo)
	}
	if err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if err := limits.Close(); err != nil {
		return err
	}
	if isNew {
		// Under another name until it is whole: a crash must not leave a register that no setup accepts.
		tmp := filepath.Join(dir, registerNewFile)
		if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		reg, err := pool.OpenRegister(tmp, id.BrokerID(), true)
		if err != nil {
			return err
		}
		if err := errors.Join(reg.Close(), os.Rename(tmp, rp)); err != nil {
			return err
		}
	} else {
		reg, err := pool.OpenRegister(rp, id.BrokerID(), false)
		if err != nil {
			return err
		}
		if err := reg.Close(); err != nil {
			return err
		}
	}
	return writeFileAtomic(filepath.Join(dir, poolBundleFile), trustBundle, 0o600)
}

// poolHost is a pool's folder, opened under its lock: by the running pool, or by a local command when none runs.
type poolHost struct {
	groups *ceiling.Groups
	dir    string
	opts   options
	log    *slog.Logger
	id     *tunnel.Identity
	unlock func()
	reg    *pool.Register
	limits *store.Limits
	kr     *localfile.Keyring
	ms     *state.Manifests
	signIn *pool.Apps // the OAuth apps, nil until needOAuthApps

	pool *pool.Pool      // nil when it doesn't run
	gw   *tunnel.Gateway // the pool's own connection's

	mu   sync.Mutex // guards cfg and apps, and orders writes of broker.json
	cfg  *config
	apps map[string]*app // the stores in use, by workspace
}

// openPool opens the register alone. It is errDaemonRunning when the pool runs.
func openPool(ctx context.Context, dir string, opts options) (*poolHost, error) {
	cfg, id, err := loadBroker(dir)
	if err != nil {
		return nil, err
	}
	if !cfg.Pool {
		return nil, errNoPool
	}
	h := &poolHost{dir: dir, opts: opts, log: poolLog(opts), id: id, cfg: cfg, apps: map[string]*app{}}
	if h.unlock, err = lockPool(ctx, dir, h.log); err != nil {
		return nil, err
	}
	if h.reg, err = pool.OpenRegister(filepath.Join(dir, registerFile), id.BrokerID(), false); err != nil {
		h.unlock()
		return nil, err
	}
	return h, nil
}

func (h *poolHost) close() {
	if h.limits != nil {
		_ = h.limits.Close()
	}
	_ = h.reg.Close()
	h.unlock()
}

// open opens what the running pool needs besides.
func (h *poolHost) open(ctx context.Context) error {
	var err error
	if h.kr, err = localfile.New(filepath.Join(h.dir, keyringFile)); err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	if h.limits, err = store.OpenLimits(ctx, store.LimitsOptions{Path: filepath.Join(h.dir, limitsFile), KeyWrapper: h.kr}); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if err := h.needOAuthApps(); err != nil {
		return err
	}
	if err := h.signIn.EndKeys(ctx); err != nil { // the next start or change tries again
		h.log.Error("OAuth apps", "err", err)
	}
	bundle, err := os.ReadFile(filepath.Join(h.dir, poolBundleFile))
	if err != nil {
		return fmt.Errorf("trust bundle: %w", err)
	}
	tb, err := tunnel.ReadTrustBundle(bundle)
	if err != nil {
		return fmt.Errorf("trust bundle: %w", err)
	}
	der, err := os.ReadFile(filepath.Join(h.dir, certFile))
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	certs, err := tunnel.NewCertificates(h.id, der, tb.BrokerCA, func(der []byte) error {
		return writeFileAtomic(filepath.Join(h.dir, certFile), der, 0o600)
	}, nil)
	if err != nil {
		return err
	}
	if h.gw, err = gatewayOf(h.cfg, h.opts, h.repinned); err != nil {
		return err
	}
	var keys pool.Backend = h.kr
	if h.opts.poolKeys != nil {
		keys = h.opts.poolKeys(h.kr)
	}
	var endingFor *time.Duration
	if text := h.cfg.ServiceEndingFor; text != "" {
		var d time.Duration
		if text != "none" {
			d, err = time.ParseDuration(text)
			if err != nil || d <= 0 {
				return errors.New("service_ending_for: use none or a positive duration such as 168h")
			}
		}
		endingFor = &d
	}
	dialer := h.opts.dialer
	if dialer == nil {
		dialer = &netguard.Dialer{AllowPrivate: h.cfg.OutboundAllowPrivate}
	}
	endingHTTP := outbound.Client(outbound.Config{Dialer: dialer, RootCAs: h.opts.outboundRoots, UserAgent: userAgent()})
	h.pool, err = pool.New(pool.Config{Dir: h.dir, Identity: h.id, Gateway: h.gw, Certificates: certs.ForPool(), Keys: keys,
		Register: h.reg, Open: h.openStore, EndingFor: endingFor, HTTP: endingHTTP, Version: version, Log: h.log, MinBackoff: h.opts.minBackoff, MaxBackoff: h.opts.maxBackoff, Stuck: h.opts.poolStuck})
	return err
}

// poolRun runs the pool until ctx ends. After ErrStuck it keeps the lock and leaves the files open: something may still write to
// them, so nobody else may begin before the process is gone.
func poolRun(ctx context.Context, dir string, opts options) error {
	h, err := openPool(ctx, dir, opts)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil // stopped while it waited
		}
		return err
	}
	if err := h.open(ctx); err != nil {
		h.close()
		return err
	}
	ln, err := listenControl(ctx, dir)
	if err != nil {
		h.close()
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		serveControl(ctx, ln, func(req controlRequest) controlResponse { return h.dispatch(ctx, req) })
	}()
	if opts.poolStarted != nil {
		opts.poolStarted(h)
	}
	h.log.Info("kelso-broker pool running", "pool", h.id.BrokerID(), "gateway", h.cfg.Gateway)
	err = h.pool.Run(ctx)
	_ = ln.Close() // before the lock is free: whoever takes it next must not find a pool that answers
	if !errors.Is(err, pool.ErrStuck) {
		cancel()
		<-controlDone // a command may write the config
		h.close()
	}
	return err
}

// openStore is pool.Config.Open: it makes the broker of one store. What isn't the store's own comes from the pool's config.
func (h *poolHost) openStore(ctx context.Context, o *pool.Opened) (pool.Runner, error) {
	h.mu.Lock()
	cfg := *h.cfg
	h.mu.Unlock()
	cfg.Pool, cfg.BrokerID, cfg.Workspace, cfg.Group = false, o.Identity.BrokerID(), o.Workspace, o.Group
	cfg.JoinTokenID, cfg.TrustBundleHash = "", ""
	opts := h.opts
	opts.manifests = h.ms
	a := &app{dir: o.Dir, opts: opts, log: h.log.With("workspace", o.Workspace), id: o.Identity, st: o.Store, cfg: &cfg, boot: time.Now(),
		in: &poolMember{host: h, opened: o}}
	if err := a.wire(ctx); err != nil {
		return nil, err
	}
	if err := a.state.BeginHostList(); err != nil {
		return nil, fmt.Errorf("change log: the host's list with which the store begins: %w", err)
	}
	h.mu.Lock()
	h.apps[o.Workspace] = a
	now := *h.cfg
	h.mu.Unlock()
	if gid, err := now.gid(); err == nil && now.GatewayIdentity != cfg.GatewayIdentity { // re-pinned meanwhile
		a.repin(gid)
	}
	// Only now, so that a change of the list or of the app's creation cap either finds this store in h.apps or is noted here.
	_ = h.noteChanges(a) // it logs what fails, and the next change or opening writes it down
	return poolStore{a}, nil
}

// poolMember is what a store's broker has from its pool.
type poolMember struct {
	host   *poolHost
	opened *pool.Opened
}

// poolStore is the broker of one store, as the pool runs it.
type poolStore struct{ a *app }

func (s poolStore) CaughtUp() error               { return s.a.state.CaughtUp() }
func (s poolStore) Run(ctx context.Context) error { return s.a.run(ctx) }

func (s poolStore) Close() {
	s.a.out.CloseIdle()
	h := s.a.in.host
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.apps[s.a.in.opened.Workspace] == s.a {
		s.a.groups.ForgetStore()
		delete(h.apps, s.a.in.opened.Workspace)
	}
}

// edit changes the pool's config and saves it.
func (h *poolHost) edit(fn func(*config)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := *h.cfg
	fn(&next)
	if next.GatewayIdentity == h.cfg.GatewayIdentity && next.OAuthCallback == h.cfg.OAuthCallback {
		return nil // each store hears of the same change
	}
	if err := next.save(h.dir); err != nil {
		return err
	}
	h.cfg = &next
	return nil
}

// repinned records the gateway identity that the pool or one of its stores moved to through a verified rotation chain.
func (h *poolHost) repinned(gid []byte) {
	if err := h.edit(func(c *config) { c.GatewayIdentity = gatewayid.Fingerprint(gid) }); err != nil {
		h.log.Error("could not save the re-pinned gateway identity", "err", err)
	}
}

type poolHandler struct {
	run    func(ctx context.Context, h *poolHost, args json.RawMessage) (any, error)
	daemon bool // it needs the running pool
}

var poolHandlers = map[string]poolHandler{
	"pool.status":                {run: poolStatus},
	"pool.managing-app":          {run: poolManagingApp},
	"pool.ordinary":              {run: poolOrdinary},
	"pool.limits":                {run: poolLimits},
	"pool.host-list.show":        {run: poolHostListShow},
	"pool.host-list.apply":       {run: poolHostListApply},
	"pool.sign-in-servers.show":  {run: poolSignInServersShow},
	"pool.sign-in-servers.apply": {run: poolSignInServersApply},
	"pool.oauth-app.set":         {run: poolOAuthAppSet},
	"pool.oauth-app.allow":       {run: poolOAuthAppAllow},
	"pool.oauth-app.for-agents":  {run: poolOAuthAppForAgents},
	"pool.oauth-app.forget":      {run: poolOAuthAppForget},
	"pool.oauth-app.remove":      {run: poolOAuthAppRemove},
	"pool.oauth-app.list":        {run: poolOAuthAppList},
	"pool.accept":                {run: poolAccept, daemon: true},
	"pool.adopt":                 {run: poolAdopt, daemon: true},
	"pool.reset":                 {run: poolReset, daemon: true},
	"pool.remove-credential":     {run: poolRemoveCredential, daemon: true},
	"pool.repin":                 {run: poolRepin},
}

func (h *poolHost) dispatch(ctx context.Context, req controlRequest) controlResponse {
	c, ok := poolHandlers[req.Cmd]
	if !ok {
		return controlResponse{Error: errIsPool.Error()}
	}
	if c.daemon && h.pool == nil {
		return controlResponse{Error: "this command needs the running pool (kelso-broker pool run)"}
	}
	return respond(c.run(ctx, h, req.Args))
}

// executePool runs a command on the running pool if there is one, otherwise on the pool's register.
func executePool(ctx context.Context, dir string, opts options, cmd string, args any) (controlResponse, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return controlResponse{}, err
	}
	defer clear(raw)
	req := controlRequest{Cmd: cmd, Args: raw}
	for {
		resp, err := callControl(ctx, dir, req)
		if !errors.Is(err, errNoDaemon) {
			return resp, err
		}
		h, err := openPool(ctx, dir, opts)
		if errors.Is(err, errDaemonRunning) {
			continue
		}
		if err != nil {
			return controlResponse{}, err
		}
		defer h.close()
		return h.dispatch(ctx, req), nil
	}
}

type poolStatusJSON struct {
	Pool            string            `json:"pool"`
	Gateway         string            `json:"gateway"`
	GatewayIdentity string            `json:"gateway_identity"`
	Running         bool              `json:"running"`
	Version         string            `json:"version,omitempty"`
	Connected       bool              `json:"connected"`
	ManagingApps    []managingAppJSON `json:"managing_apps"`
	Ordinary        bool              `json:"ordinary"` // ordinary workspaces may have stores
	Limits          limitsJSON        `json:"limits"`
	Stores          []pool.Status     `json:"stores"`
	Notes           []string          `json:"notes,omitempty"` // what the host has to do before a day comes
}

type limitsJSON struct {
	Stores      uint   `json:"stores"`
	Pending     uint   `json:"pending"`
	FreeMiB     uint64 `json:"free_mib"`
	PerStoreMiB uint64 `json:"per_store_mib"`
}

func limitsOut(l pool.Limits) limitsJSON {
	return limitsJSON{Stores: l.Stores, Pending: l.Pending, FreeMiB: l.FreeBytes >> 20, PerStoreMiB: l.StoreBytes >> 20}
}

func poolStatus(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	s, err := h.reg.Settings()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	out := poolStatusJSON{Pool: h.id.BrokerID(), Gateway: h.cfg.Gateway, GatewayIdentity: h.cfg.GatewayIdentity, ManagingApps: managingAppsOut(s), Ordinary: s.Ordinary,
		Limits: limitsOut(s.Limits)}
	h.mu.Unlock()
	if h.pool != nil {
		out.Running, out.Version, out.Connected = true, version, h.pool.Connected()
		out.Stores, err = h.pool.Stores()
	} else {
		out.Stores, err = pool.StoresOf(h.dir, h.reg)
	}
	if out.Stores == nil {
		out.Stores = []pool.Status{}
	}
	if err != nil {
		return out, err
	}
	out.Notes = h.appNotes()
	return out, nil
}

// appNotes are the notes on the OAuth apps with which somebody may sign in. What stands in their way is a note too: a host asks for
// the status when something is wrong, and gets the rest of it.
func (h *poolHost) appNotes() (notes []string) {
	err := h.needOAuthApps()
	var all []pool.OAuthApp
	if err == nil {
		all, err = h.signIn.All()
	}
	if err != nil {
		return []string{"the OAuth apps can't be read, so nobody can sign in with one (see pool oauth-app list): " + err.Error()}
	}
	for _, a := range all {
		if n := unmarkedApp(h.ms, a); n != "" && (a.Owner != "" || len(a.For) > 0) {
			notes = append(notes, n)
		}
	}
	return notes
}

type ordinaryArgs struct {
	Allow bool `json:"allow"`
}

func poolOrdinary(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in ordinaryArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := h.reg.AllowOrdinary(in.Allow); err != nil {
		return nil, err
	}
	if in.Allow {
		return "ordinary workspaces get a store in this pool from now on", nil
	}
	return "ordinary workspaces get no new store in this pool; the stores they have stay", nil
}

type limitsArgs struct {
	Stores      *uint   `json:"stores,omitempty"`
	Pending     *uint   `json:"pending,omitempty"`
	FreeMiB     *uint64 `json:"free_mib,omitempty"`
	PerStoreMiB *uint64 `json:"per_store_mib,omitempty"`
}

// poolLimits shows the limits, after changing those that are given.
func poolLimits(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in limitsArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	s, err := h.reg.Settings()
	if err != nil {
		return nil, err
	}
	l := s.Limits
	const maxMiB = 1 << 40
	if in.FreeMiB != nil && *in.FreeMiB > maxMiB || in.PerStoreMiB != nil && *in.PerStoreMiB > maxMiB {
		return nil, errors.New("that is more than any disk has")
	}
	if in.Stores != nil {
		l.Stores = *in.Stores
	}
	if in.Pending != nil {
		l.Pending = *in.Pending
	}
	if in.FreeMiB != nil {
		l.FreeBytes = *in.FreeMiB << 20
	}
	if in.PerStoreMiB != nil {
		l.StoreBytes = *in.PerStoreMiB << 20
	}
	if l != s.Limits {
		if err := h.reg.SetLimits(l); err != nil {
			return nil, err
		}
	}
	return limitsOut(l), nil
}

type poolStoreArgs struct {
	Workspace  string `json:"workspace"`
	Connection string `json:"connection,omitempty"`
	Slot       string `json:"slot,omitempty"`
}

func poolAccept(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in poolStoreArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := h.pool.Accept(ctx, in.Workspace); err != nil {
		return nil, err
	}
	return "the store of " + in.Workspace + " goes on as it is, without what its missing keys open (see kelso-broker pool status)", nil
}

func poolAdopt(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in poolStoreArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := h.pool.Adopt(ctx, in.Workspace); err != nil {
		return nil, err
	}
	return "the store of " + in.Workspace + " is this pool's again (see kelso-broker pool status)", nil
}

func poolReset(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in poolStoreArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := h.pool.Reset(ctx, in.Workspace); err != nil {
		return nil, err
	}
	return "the store of " + in.Workspace + " begins anew once the gateway confirms it, without what it held (see kelso-broker pool status)", nil
}

func poolRemoveCredential(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in poolStoreArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := h.pool.RemoveCredential(ctx, in.Workspace, in.Connection, in.Slot); err != nil {
		return nil, err
	}
	return "removed the damaged credential of " + in.Connection + ", slot " + in.Slot, nil
}

type poolRepinArgs struct {
	GatewayIdentity string `json:"gateway_identity,omitempty"`
	GrantKeys       bool   `json:"grant_keys,omitempty"`
}

// poolRepin is `trust repin` for a pool: it and all its stores have the same gateway.
func poolRepin(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in poolRepinArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.GrantKeys {
		if h.pool == nil {
			return nil, errors.New("--grant-keys needs the running pool (kelso-broker pool run)")
		}
		return fmt.Sprintf("%d stores take the gateway's present grant keys at the pool's next connection, which begins now. "+
			"If the pool ends before that, run this again", h.pool.RepinKeys()), nil
	}
	gid, err := parseGID(in.GatewayIdentity)
	if err != nil {
		return nil, err
	}
	if err := h.edit(func(c *config) { c.GatewayIdentity = gatewayid.Fingerprint(gid) }); err != nil {
		return nil, err
	}
	if h.gw != nil {
		h.gw.Repin(gid)
		h.mu.Lock()
		apps := slices.Collect(maps.Values(h.apps))
		h.mu.Unlock() // a store that writes the pool's config holds its own lock
		for _, a := range apps {
			a.repin(gid)
		}
		h.pool.Reconnect()
	}
	return "gateway identity re-pinned to " + gatewayid.Fingerprint(gid) + " for the pool and its stores", nil
}

const poolUsage = `usage: kelso-broker [--state-dir DIR] pool <command> [flags]

One process that holds the stores of many workspaces. Its folder is its own: a broker's can't become a pool's.

  setup                                      enrol this host's pool with a gateway (flags as join)
  run                                        run the pool (flags as run)
  status                                     the pool, its limits and its stores, and what is wrong with them
  managing-app allow APP [--allow-changes]   let the workspaces of a managing app have stores here. Accounts that are connected
                                             there are read only; with --allow-changes, new ones may also be changed, with
                                             uploads, requests kelso doesn't recognise and the services' own tools
  managing-app refuse APP                    let them have no new stores
  ordinary allow | refuse                    the same for workspaces that no app manages
  host-list show | apply [--file FILE]       which apps belong to which product, for all stores (JSON on stdin by default)
  sign-in-servers show [--json] | apply [--file FILE]
                                             allow public servers and/or listed trusted origins for mail, Mattermost and GitLab
  oauth-app set CONNECTOR --client-id ID [--owner APP]     enter an OAuth app that people sign in with, or its new secret (on
                                             stdin): a managing app's own one, or without --owner the host's
  oauth-app allow | refuse CONNECTOR --client-id ID --managing-app APP
                                             let a managing app's workspaces use one of the host's apps, or no longer
  oauth-app for-agents | not-for-agents CONNECTOR --client-id ID
                                             state that the app is marked for AI agents at the service, or take that back
  oauth-app forget-previous CONNECTOR --client-id ID       end the secret before, which is tried until then
  oauth-app remove CONNECTOR --client-id ID  take an app away: what people signed in to with it can't be renewed
  oauth-app list                             the OAuth apps, without their secrets
  limits show | set                          the most stores, enrolments under way, and disk space that stays free
  store accept WORKSPACE                     go on with a store whose file and keys come from different backups
  store adopt WORKSPACE                      take in a store that the pool's register, from an older backup,
                                             doesn't know or takes for a new one
  store reset WORKSPACE                      begin a store anew that such a register takes for a new one and that is
                                             lost or damaged: what it held is given up for good
  store remove-credential WORKSPACE --connection ID [--slot S]     remove a damaged credential
  repin --gateway-identity kelso-gw:…        trust another gateway identity, for the pool and all its stores
  repin --grant-keys                         have every store trust the grant keys that the gateway has now, when
                                             they refuse every call because a key was revoked while the pool was off

A store's folder, stores/WORKSPACE, takes the commands of a broker while the pool runs: kelso-broker --state-dir … connection list
`

// poolCommand runs `kelso-broker pool …`.
func poolCommand(ctx context.Context, dir string, args []string, e *env) error {
	if len(args) == 0 {
		return usagef("pool: missing subcommand\n\n%s", poolUsage)
	}
	help := func(arg string) bool { return slices.Contains([]string{"help", "-h", "-help", "--help"}, arg) }
	name, rest := args[0], args[1:]
	if help(name) {
		_, err := fmt.Fprint(e.stdout, poolUsage)
		return err
	}
	if slices.Contains([]string{"managing-app", "ordinary", "host-list", "sign-in-servers", "oauth-app", "limits", "store"}, name) {
		if len(rest) == 0 {
			return usagef("pool %s: missing subcommand\n\n%s", name, poolUsage)
		}
		if help(rest[0]) {
			_, err := fmt.Fprint(e.stdout, poolUsage)
			return err
		}
		name, rest = name+" "+rest[0], rest[1:]
	}
	fs := newFlags("pool "+name, e)
	call := func(cmd string, a any) error {
		resp, err := executePool(ctx, dir, e.opts, cmd, a)
		if err != nil {
			return err
		}
		return e.print(resp)
	}
	switch name {
	case "setup":
		if slices.ContainsFunc(rest, func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return name == "--allow-changes" || name == "-allow-changes"
		}) {
			return usagef("pool setup: --allow-changes is for a single broker. In a pool it is set for each managing app: " +
				"kelso-broker pool managing-app allow APP --allow-changes. The store of an ordinary workspace has its own settings: " +
				"kelso-broker --state-dir <pool folder>/stores/WORKSPACE settings apply, while the pool runs")
		}
		in, err := joinFlags(fs, rest, e)
		if err != nil {
			return err
		}
		in.Pool = true
		return join(ctx, dir, in, e.opts, e.stdout)
	case "run":
		if err := e.runFlags(fs, rest); err != nil {
			return err
		}
		return poolRun(ctx, dir, e.opts)
	case "status", "limits show":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if name == "status" {
			if err := pendingStatus(dir, e.stdout); err != nil {
				return err
			}
			return call("pool.status", struct{}{})
		}
		return call("pool.limits", struct{}{})
	case "managing-app allow", "managing-app refuse":
		in := managingAppArgs{Allow: name == "managing-app allow"}
		if in.Allow {
			fs.BoolFunc("allow-changes", "accounts connected from now on in any workspace of this app may also be changed: upload files, "+
				"send requests kelso doesn't recognise and use the services' own tools (default: what was set before, at first read only; "+
				"--allow-changes=false: read only again)", func(v string) error {
				yes, err := strconv.ParseBool(v)
				in.AllowChanges = &yes
				return err
			})
		}
		var err error
		if in.App, err = parse(fs, rest, true); err != nil {
			return err
		}
		return call("pool.managing-app", in)
	case "ordinary allow", "ordinary refuse":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("pool.ordinary", ordinaryArgs{Allow: name == "ordinary allow"})
	case "host-list show":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("pool.host-list.show", struct{}{})
	case "sign-in-servers show":
		in := signInServersShowArgs{}
		fs.BoolVar(&in.JSON, "json", false, "print the policy as JSON for apply")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("pool.sign-in-servers.show", in)
	case "sign-in-servers apply":
		var in signInServersArgs
		file := fs.String("file", "", "an object with sign_in_servers as JSON (default stdin); [] closes all three services")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if err := readJSONInput(*file, e, &in); err != nil {
			return err
		}
		return call("pool.sign-in-servers.apply", in)
	case "host-list apply":
		var in hostListJSON
		file := fs.String("file", "", "the whole list as JSON, as pool host-list show prints it (default stdin)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if err := readJSONInput(*file, e, &in); err != nil {
			return err
		}
		return call("pool.host-list.apply", in)
	case "oauth-app set", "oauth-app allow", "oauth-app refuse", "oauth-app for-agents", "oauth-app not-for-agents",
		"oauth-app forget-previous", "oauth-app remove", "oauth-app list":
		return poolOAuthAppCommand(name[len("oauth-app "):], rest, e, fs, call)
	case "limits set":
		var in limitsArgs
		stores, pending := fs.Uint("stores", 0, "the most stores that aren't removed"), fs.Uint("pending", 0, "the most enrolments under way at once")
		free := fs.Uint64("free-mib", 0, "disk space that stays free, in MiB")
		per := fs.Uint64("per-store-mib", 0, "disk space set aside for each enrolment under way, in MiB")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		given := givenFlags(fs)
		if len(given) == 0 {
			return usagef("pool limits set: choose --stores, --pending, --free-mib or --per-store-mib")
		}
		if given["stores"] {
			in.Stores = stores
		}
		if given["pending"] {
			in.Pending = pending
		}
		if given["free-mib"] {
			in.FreeMiB = free
		}
		if given["per-store-mib"] {
			in.PerStoreMiB = per
		}
		return call("pool.limits", in)
	case "store accept", "store adopt", "store reset":
		workspace, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		return call("pool."+name[len("store "):], poolStoreArgs{Workspace: workspace})
	case "store remove-credential":
		var in poolStoreArgs
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&in.Slot, "slot", "default", "credential slot")
		workspace, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		if in.Connection == "" {
			return usagef("pool store remove-credential: --connection is required")
		}
		in.Workspace = workspace
		return call("pool.remove-credential", in)
	case "repin":
		var in poolRepinArgs
		fs.StringVar(&in.GatewayIdentity, "gateway-identity", "", "the gateway identity to pin, kelso-gw:…")
		fs.BoolVar(&in.GrantKeys, "grant-keys", false, "have every store trust the grant keys that the gateway has now")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if (in.GatewayIdentity != "") == in.GrantKeys {
			return usagef("pool repin: choose --gateway-identity or --grant-keys")
		}
		return call("pool.repin", in)
	}
	return usagef("unknown command %q\n\n%s", "pool "+name, poolUsage)
}

// printPoolJoined says what the host does next.
func printPoolJoined(w io.Writer) {
	_, _ = fmt.Fprint(w, "\nThe pool is set up. It takes no workspace yet: name the apps whose workspaces it may hold with\n"+
		"kelso-broker pool managing-app allow APP, then start it with kelso-broker pool run.\n"+
		"Its folder holds the keys and the credentials of all its stores. Whoever has a copy of it has them too.\n")
}
