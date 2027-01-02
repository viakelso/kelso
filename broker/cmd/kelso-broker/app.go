package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "0.0.0-dev"

func userAgent() string { return "kelso-broker/" + version }

// options are the parts tests replace.
type options struct {
	// dialer is the outbound dialer (default: netguard with the config's private-host allow-list).
	dialer *netguard.Dialer
	// outboundRoots verifies services' certificates (default: the system roots).
	outboundRoots *x509.CertPool
	// gatewayRoots verifies the gateway's certificate (default: the system roots plus the config's CA file).
	gatewayRoots *x509.CertPool
	log          *slog.Logger
	// started is called once `run` serves (tests).
	started func(*app)
	// manifests replaces the embedded connector manifests.
	manifests *state.Manifests
	// joinPoll overrides the interval between Register calls while pending.
	joinPoll time.Duration
	// backoff overrides the tunnel reconnect delays.
	minBackoff, maxBackoff time.Duration
	// healthInterval overrides the period of Health frames.
	healthInterval time.Duration
	// watchClock, when set, is the clock of the watch scheduler (its emitter and poll summaries too) and the stream host
	// only (the kelso_e2e hook).
	watchClock clock.Clock
	// maxResponse is the broker's own ceiling on the response size, in bytes (run --max-response-mib,
	// KELSO_BROKER_MAX_RESPONSE_MIB); 0: none, the gateway's applies (tunnel.Config.MaxResponseCeiling).
	maxResponse uint64
	// maxRequest is the same for a call's request body (run --max-request-mib, KELSO_BROKER_MAX_REQUEST_MIB;
	// tunnel.Config.MaxRequestCeiling).
	maxRequest uint64
	// mailNesting, mailAnswer (bytes) and mailReply (bytes) bound what a mail server's answers may make the broker
	// hold (run --mail-max-nesting, --mail-max-answer-mib, --mail-max-reply-kib); 0: the mail transport's default.
	mailNesting           int
	mailAnswer, mailReply int64
	// poolStarted is called once `pool run` serves, poolKeys replaces a pool's key backend, and poolStuck is pool.Config.Stuck
	// (tests).
	poolStarted func(*poolHost)
	poolKeys    func(*localfile.Keyring) pool.Backend
	poolStuck   time.Duration
	// keyPatience is how long the key service that seals the keyring is asked again while it doesn't answer; at least a
	// command's.
	keyPatience time.Duration
}

// app is an opened broker: its identity, store and state, outbound, OAuth and executor.
type app struct {
	dir   string
	opts  options
	log   *slog.Logger
	id    *tunnel.Identity
	st    *store.Store
	state *state.State
	out   *outbound.Outbound
	oauth *oauth.Manager
	keys  *tunnel.Keys
	gw    *tunnel.Gateway
	exec  *verify.Executor
	rl    *receipts.Log
	mail  *mail.Transport
	srcs  *watch.Sources
	guard *streams.Guard   // the executor's outbound: refuses op requests a long-poll stream conflicts with
	lim   *ceiling.Limiter // shared by calls and polls
	boot  time.Time
	in    *poolMember // nil: a broker of its own

	// Rate group budgets, shared by calls and polls.
	groups   *ceiling.Groups
	rateKeys *ratekey.Keys

	late sync.WaitGroup // what the tunnel left to be written; run waits for it

	hostList struct{ scans, notes, again bool } // what runs for the pool's list, guarded by poolHost.mu

	mu     sync.Mutex // guards cfg and client
	cfg    *config
	client *tunnel.Client       // set while `run` serves
	certs  *tunnel.Certificates // set while `run` serves
	sch    *watch.PollScheduler // set while `run` serves
}

// loadBroker reads who a joined broker is: its config and the public half of its identity. It takes no lock and needs no key.
func loadBroker(dir string) (*config, tunnel.PublicIdentity, error) {
	none := tunnel.PublicIdentity{}
	cfg, err := loadConfig(dir)
	if err != nil {
		return nil, none, err
	}
	if err := checkDir(dir); err != nil {
		return nil, none, err
	}
	id, err := tunnel.LoadPublicIdentity(filepath.Join(dir, identityFile))
	if err != nil {
		return nil, none, fmt.Errorf("identity: %w", err)
	}
	if id.BrokerID() != cfg.BrokerID {
		return nil, none, errors.New("the identity file is not this broker's")
	}
	return cfg, id, nil
}

// openIdentity opens the keys of the broker that loadBroker named.
func openIdentity(ctx context.Context, dir string, is tunnel.PublicIdentity, kw keywrap.KeyWrapper) (*tunnel.Identity, error) {
	id, err := tunnel.OpenIdentity(ctx, filepath.Join(dir, identityFile), kw)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	if id.BrokerID() != is.BrokerID() {
		return nil, errors.New("the identity file is not this broker's")
	}
	return id, nil
}

// storeRetry is how often openStore tries a state file another process has open (bbolt's own retry interval).
const storeRetry = 50 * time.Millisecond

// openStore opens the state file, waiting while another process has it open: a local command, or a broker that is
// starting or stopping. The wait has no time limit, as such a process ends its turn; it ends with ctx, or with
// errDaemonRunning once a broker answers on the control socket, because that one keeps the file while it runs.
func openStore(ctx context.Context, dir string, log *slog.Logger, o store.Options) (*store.Store, error) {
	o.Path = filepath.Join(dir, storeFile)
	for logged := false; ; {
		st, err := store.Open(ctx, o)
		if !errors.Is(err, store.ErrLocked) {
			return st, err
		}
		c, err := dialControl(ctx, dir)
		if err == nil {
			_ = c.Close()
			return nil, errDaemonRunning
		}
		if !errors.Is(err, errNoDaemon) {
			return nil, err
		}
		if !logged {
			logged = true
			log.Warn("another kelso-broker process has the state file open; waiting for it", "file", o.Path)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the state file: %w", ctx.Err())
		case <-time.After(storeRetry):
		}
	}
}

// openApp opens a joined broker's state directory. The store is locked while it is open, so only one process (the
// running broker, or a local command when none runs) has it; openStore says how it waits for another.
func openApp(ctx context.Context, dir string, opts options) (*app, error) {
	cfg, _, err := loadBroker(dir)
	if err != nil {
		return nil, err
	}
	if cfg.Pool {
		return nil, errIsPool
	}
	log := opts.log
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	opts.log = log
	kr, err := openKeyring(ctx, dir, opts)
	if err != nil {
		return nil, err
	}
	st, err := openStore(ctx, dir, log, store.Options{KeyWrapper: kr, Workspace: cfg.Workspace, BrokerGroup: cfg.Group})
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	cfg, who, err := loadBroker(dir) // as it is now: a join may have ended while this waited for the store
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	id, err := openIdentity(ctx, dir, who, kr)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	a := &app{dir: dir, opts: opts, log: log, id: id, st: st, cfg: cfg, boot: time.Now()}
	if err := a.wire(ctx); err != nil {
		_ = st.Close()
		return nil, err
	}
	return a, nil
}

func (a *app) wire(ctx context.Context) error {
	cfg := a.cfg
	d := a.opts.dialer
	if d == nil {
		d = &netguard.Dialer{AllowPrivate: cfg.OutboundAllowPrivate}
	}
	var apps oauth.HostApps
	if app := a.st.ManagingApp(); a.in != nil && app != "" {
		apps = a.in.host.signIn.Of(app)
	}
	a.groups = ceiling.NewGroups()
	if a.in != nil {
		h := a.in.host
		h.mu.Lock()
		if h.groups == nil {
			h.groups = ceiling.NewPoolGroups()
		}
		a.groups = h.groups.ForStore(cfg.Workspace)
		h.mu.Unlock()
	}
	ocfg := outbound.Config{Groups: a.groups, Dialer: d, RootCAs: a.opts.outboundRoots, UserAgent: userAgent(), Apps: apps}
	if a.in != nil {
		ocfg.SignInServer = func(service, origin string) outbound.ServerAdmission {
			return poolInputServer{pool.SignInServer{Register: a.in.host.reg, Service: service, Origin: origin, Dialer: d}}
		}
	}
	out, err := outbound.New(ocfg, a.st)
	if err != nil {
		return err
	}
	// The mail transport (ADR-0060): IMAP and SMTP through the same SSRF guard, credentials from the store.
	var admission func(string) mail.ServerAdmission
	var checkInputServers func(context.Context, brokerlocal.ConnectionRecord) error
	if a.in != nil {
		admission = func(origin string) mail.ServerAdmission {
			return poolInputServer{pool.SignInServer{Register: a.in.host.reg, Service: "mail", Origin: origin, Dialer: d}}
		}
		checkInputServers = func(ctx context.Context, rec brokerlocal.ConnectionRecord) error {
			if rec.Connector != "mail" && rec.Connector != "mattermost" && rec.Connector != "gitlab" {
				return &state.ChangeError{Code: "staging_unsupported"}
			}
			for _, entry := range rec.Fence[brokerlocal.SlotDefault] {
				port := uint16(443)
				if entry.Port != nil {
					port = *entry.Port
				}
				origin := entry.Scheme + "://" + net.JoinHostPort(entry.Host, strconv.Itoa(int(port)))
				server := poolInputServer{pool.SignInServer{Register: a.in.host.reg, Service: rec.Connector, Origin: origin, Dialer: d}}
				if err := server.Check(ctx); err != nil {
					return err
				}
			}
			return nil
		}
	}
	mt, err := mail.New(mail.Config{Dialer: d, Admission: admission, RootCAs: a.opts.outboundRoots, Credentials: a.st.Credential, Store: a.st, Log: a.log,
		MaxNesting: a.opts.mailNesting, MaxReply: a.opts.mailReply,
		MaxAnswer: func() int64 { return min(cmp.Or(a.opts.mailAnswer, mail.DefaultMaxAnswer), a.exec.MaxResponse()) }})
	if err != nil {
		return err
	}
	ms := a.opts.manifests
	if ms == nil {
		if ms, err = state.EmbeddedManifests(); err != nil {
			return err
		}
	}
	a.srcs = watch.NewSources(ms, a.opts.watchClock)
	var limits *store.Limits
	var list func() (brokerlocal.HostList, error)
	var lists func() ([]store.ListChange, error)
	var oauthApp func(connector, client string) (string, bool, error)
	var signIns func() (*brokerv1.SignInOffers, error)
	var appCap func() brokerlocal.Ceiling
	if a.in != nil {
		limits, list, lists = a.in.host.limits, a.in.host.reg.HostList, a.in.host.reg.HostListChanges
		oauthApp = a.in.host.reg.OAuthApp
		if app := a.st.ManagingApp(); app != "" {
			// The app is the enrolment's, which nothing changes: no message of the gateway chooses whose cap counts.
			var said atomic.Bool // the regular reports read the cap too: one error is said once
			appCap = func() brokerlocal.Ceiling {
				c, err := a.in.host.reg.CreationCap(app)
				if was := said.Swap(err != nil); err != nil && !was {
					a.log.Error("new connections are read only", "err", err)
				}
				return c
			}
			offered := a.in.host.signIn.Of(app)
			var manifests []manifest.Manifest
			for _, m := range ms.All() {
				manifests = append(manifests, m.Manifest)
			}
			signIns = func() (*brokerv1.SignInOffers, error) { return offered.SignIns(manifests) }
		}
	}
	s, err := state.New(ctx, state.Config{Store: a.st, Limits: limits, HostList: list, HostListChanges: lists, OAuthApp: oauthApp, SignIns: signIns, AppCap: appCap, CheckInputServers: checkInputServers, Manifests: ms, Workspace: cfg.Workspace, BrokerID: cfg.BrokerID,
		Sealing: a.id.Sealing, Prober: mail.Prober{Mail: mt, Next: out}, Signer: a.id.Signer(), Sources: a.srcs})
	if err != nil {
		return err
	}
	redirect := cfg.Gateway + oauth.CallbackPath
	if oauth.CallbackURL(cfg.OAuthCallback) {
		redirect = cfg.OAuthCallback
	}
	om, err := oauth.New(oauth.Config{State: s, BrokerID: cfg.BrokerID, RedirectURI: redirect,
		HTTP: outbound.Client(ocfg), UserAgent: userAgent(), Apps: apps})
	if err != nil {
		return err
	}
	out.SetRefresher(om)
	out.SetPermits(s)
	mt.SetPermit(s.Permit)
	s.SetRenewer(om.Prepare) // a check probes the renewed OAuth credential, as a call uses it
	tb, err := s.TrustBundle()
	if err != nil {
		return err
	}
	if a.in != nil && (tb == nil || a.in.opened.Repin) { // a new store, or its host said so
		tb = a.in.opened.TrustBundle
		if err := errors.Join(s.PinTrustBundle(tb), tunnel.ResetKeyset(a.st)); err != nil {
			return err
		}
	}
	keys, err := tunnel.NewKeys(a.st, tb, nil)
	if err != nil {
		return err
	}
	// A keyset the gateway rotates is logged and recorded locally (06 Gateway keys), not only reported to it.
	keys.Log = a.log
	keys.LogAccepted = func(tx *store.Tx, ev tunnel.KeysetEvent) error {
		return s.LogKeysetTx(tx, ev.Prev, ev.Next, ev.Alert)
	}
	keys.OnKeyset = func(ev tunnel.KeysetEvent) {
		if ev.Next != nil {
			s.MaintainLog() // the entry went in with the pin
			return
		}
		if err := s.LogKeyset(ev.Prev, ev.Next, ev.Alert); err != nil {
			a.log.Error("change log: keyset", "err", err)
		}
	}
	settings, err := s.Settings()
	if err != nil {
		return err
	}
	rl, err := receipts.New(a.st, a.id.Signer(), receipts.Options{})
	if err != nil {
		return err
	}
	a.lim = ceiling.NewLimiter(time.Now, settings.MaxInflight)
	a.guard = streams.NewGuard(out)
	ex, err := verify.New(verify.Config{BrokerID: cfg.BrokerID, Workspace: cfg.Workspace, Boot: a.boot, Keys: keys, State: s,
		Limiter: a.lim, Groups: a.groups, ShareKey: a.shareKey, Outbound: a.guard, Mail: mt,
		Scanner: leakscan.Scanner{}, Credentials: om, Receipts: rl, Log: a.log})
	if err != nil {
		return err
	}
	gw, err := a.gateway()
	if err != nil {
		return err
	}
	a.rateKeys = ratekey.New(s)
	a.out, a.state, a.oauth, a.keys, a.exec, a.gw, a.rl, a.mail = out, s, om, keys, ex, gw, rl, mt
	return nil
}

// gateway returns the pinned gateway connection settings.
func (a *app) gateway() (*tunnel.Gateway, error) {
	return gatewayOf(a.cfg, a.opts, a.repinned)
}

func gatewayOf(cfg *config, opts options, repinned func(gid []byte)) (*tunnel.Gateway, error) {
	gid, err := cfg.gid()
	if err != nil {
		return nil, err
	}
	roots, err := gatewayRoots(cfg, opts.gatewayRoots)
	if err != nil {
		return nil, err
	}
	return &tunnel.Gateway{URL: cfg.Gateway, GID: gid, RootCAs: roots, BindingOnly: cfg.BindingOnly,
		Proxy: http.ProxyFromEnvironment, DialContext: gatewayDialer(cfg.Gateway), OnRotated: repinned}, nil
}

// gatewayRoots returns the roots for the gateway certificate: the system roots plus the config's CA file.
func gatewayRoots(cfg *config, override *x509.CertPool) (*x509.CertPool, error) {
	if override != nil {
		return override, nil
	}
	if cfg.CAFile == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pem, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("ca file: %w", err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca file: no PEM certificate")
	}
	return pool, nil
}

// gatewayOAuthCallback takes the OAuth callback URL the gateway named in Welcome: later sign-ins send it as their
// redirect URI, and broker.json keeps it for the next start. A URL that isn't a canonical https callback is ignored.
func (a *app) gatewayOAuthCallback(u string) {
	if a.oauth == nil || !a.oauth.SetRedirectURI(u) {
		if a.oauth != nil {
			a.log.Warn("the gateway named an OAuth callback that is not an https callback URL; ignored")
		}
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.OAuthCallback == u {
		return
	}
	a.cfg.OAuthCallback = u
	if err := a.saveConfig(func(c *config) { c.OAuthCallback = u }); err != nil {
		a.log.Error("could not save the gateway's OAuth callback", "err", err)
		return
	}
	a.log.Info("OAuth sign-ins name the gateway's callback", "redirect_uri", u)
}

// saveConfig keeps what the gateway changed for the next start. A pool's store has no config of its own: change is made in the
// pool's.
func (a *app) saveConfig(change func(*config)) error {
	if a.in == nil {
		return a.cfg.save(a.dir)
	}
	return a.in.host.edit(change)
}

// repinned records a gateway identity the broker moved to through a verified rotation chain.
func (a *app) repinned(gid []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.GatewayIdentity = gatewayid.Fingerprint(gid)
	if err := a.saveConfig(func(c *config) { c.GatewayIdentity = gatewayid.Fingerprint(gid) }); err != nil {
		a.log.Error("could not save the re-pinned gateway identity", "err", err)
		return
	}
	a.log.Warn("the gateway rotated its identity key through a verified chain; re-pinned",
		"gateway_identity", a.cfg.GatewayIdentity)
}

func (a *app) close() {
	if a.exec != nil {
		a.exec.CloseServiceQuestions()
	}
	a.out.CloseIdle()
	_ = a.st.Close()
}

// shareKey lets a connection's calls draw on the budget it shares (watch.PollScheduler.ShareKey).
func (a *app) shareKey(ctx context.Context, con string) {
	a.mu.Lock()
	sch := a.sch
	a.mu.Unlock()
	if sch != nil {
		sch.ShareKey(ctx, con)
	} else if a.in != nil && a.rateKeys != nil {
		k := a.rateKeys.Of(ctx, con)
		a.groups.SharedApp(con, k.App)
		a.groups.Place(con, k.Place)
		a.groups.Share(con, k.Limit)
	}
}

// notify tells the running tunnel that local state changed.
func (a *app) notify() {
	a.mu.Lock()
	c := a.client
	a.mu.Unlock()
	if c != nil {
		c.Notify()
	}
}

// run serves the tunnel and the control socket until ctx ends.
func (a *app) run(ctx context.Context) error {
	certs, err := a.certificates()
	if err != nil {
		return err
	}
	settings, err := a.state.Settings()
	if err != nil {
		return err
	}
	sch, err := watch.NewScheduler(watch.Config{State: a.state, Sources: a.srcs, Outbound: a.out, Mail: a.mail,
		Clock:   a.opts.watchClock, // kelso_e2e watch clock (nil: real)
		Scanner: leakscan.Scanner{}, Receipts: a.rl, Log: a.log, Limiter: a.lim, Groups: a.groups, Keys: ratekey.New(a.state)})
	if err != nil {
		return err
	}
	host, err := streams.New(streams.Config{DisableSocketMode: a.in != nil, State: a.state, Sources: a.srcs, Scheduler: sch, Emitter: sch.Emitter(),
		Clock:     a.opts.watchClock, // kelso_e2e watch clock (nil: real)
		Summaries: sch.Summaries(), Outbound: a.out, Scanner: leakscan.Scanner{}, Receipts: a.rl, Guard: a.guard, Log: a.log})
	if err != nil {
		return err
	}
	idleWake := make(chan struct{}, 1) // mail IDLE (32 IDLE): the watched folders changed
	a.srcs.OnChange(func(changed []brokerlocal.SourceRecord) {
		sch.Sources(changed)
		host.Changed(changed)
		select {
		case idleWake <- struct{}{}:
		default:
		}
	})
	if c := a.opts.maxResponse; c > 0 {
		a.exec.SetMaxResponse(tunnel.ResponseSize(tunnelwire.DefaultMaxResponse, c)) // until a Welcome says
		a.log.Info("tunnel: this broker's response-size ceiling: the smaller of it and the gateway's applies",
			"ceiling_bytes", c)
	}
	if c := a.opts.maxRequest; c > 0 {
		a.log.Info("tunnel: this broker's request-size ceiling: the smaller of it and the gateway's applies",
			"ceiling_bytes", c)
	}
	var permit func(context.Context) ([]byte, error)
	if a.in != nil {
		permit = a.in.opened.Permit
	}
	client, err := tunnel.NewClient(tunnel.Config{Permit: permit, Gateway: a.gw, Watch: sch, Certificates: certs, Exec: a.exec, State: a.state,
		Keys: a.keys, BrokerID: a.cfg.BrokerID, Version: version, MaxInflight: uint32(settings.MaxInflight), //nolint:gosec // G115: small
		Boot: a.boot, Log: a.log, MinBackoff: a.opts.minBackoff, MaxBackoff: a.opts.maxBackoff,
		HealthInterval: a.opts.healthInterval, GatewayClock: a.exec.SetGatewayClockAhead,
		FileProtocol:        a.gatewayFileProtocol, // files.go
		ReceiptVersion:      a.rl.SetGatewayReads,
		OAuthCallback:       a.gatewayOAuthCallback,
		ServiceQuestions:    a.exec.SetServiceQuestions,
		ServiceQuestionEnds: a.exec.ServiceQuestionEnds(),
		DropServiceQuestion: a.exec.DropServiceQuestion,
		MaxResponse:         a.exec.SetMaxResponse, // the response size bounds every call's answer
		RequestLimits:       a.exec.SetRequestLimits,
		MaxResponseCeiling:  a.opts.maxResponse,
		MaxRequestCeiling:   a.opts.maxRequest})
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.client, a.certs, a.sch = client, certs, sch
	a.mu.Unlock()
	ln, err := listenControl(ctx, a.dir)
	if err != nil && a.in == nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	controlDone := make(chan struct{})
	if err != nil { // the path may be too long for a socket: no reason to keep the workspace from its store
		a.log.Warn("no control socket: this store takes no local command", "err", err)
		close(controlDone)
	} else {
		go func() {
			defer close(controlDone)
			serveControl(ctx, ln, func(req controlRequest) controlResponse { return dispatch(ctx, a, req, true) })
		}()
	}
	questionsDone := make(chan struct{})
	go func() { defer close(questionsDone); a.sweepQuestions(ctx) }()
	schDone := make(chan struct{})
	go func() {
		defer close(schDone)
		_ = sch.Run(ctx)
	}()
	idleDone, streamsDone := make(chan struct{}), make(chan struct{})
	// Nothing writes to the store or the folder after run returns. The scheduler first counts the receipts of the polls the end
	// cut short, and the mail idler, which reads connections and credentials from the store, ends its IDLE sessions (within
	// mail.IdleStop).
	defer func() {
		cancel()
		<-schDone
		<-streamsDone
		<-controlDone
		<-questionsDone
		a.late.Wait()
		tm := time.NewTimer(mail.IdleStop)
		defer tm.Stop()
		select {
		case <-idleDone:
		case <-tm.C:
			a.log.Warn("mail: the IDLE sessions did not end in time; stopping without them", "waited", mail.IdleStop)
		}
	}()
	go func() {
		defer close(streamsDone)
		_ = host.Run(ctx)
	}()
	go func() {
		defer close(idleDone)
		_ = a.mail.Idle(ctx, mail.IdleConfig{State: a.state, Hooks: sch, Log: a.log, Changed: idleWake})
	}()
	if a.opts.started != nil {
		a.opts.started(a)
	}
	a.log.Info("kelso-broker running", "broker", a.cfg.BrokerID, "gateway", a.cfg.Gateway)
	err = client.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// certificates returns the broker's certificate and its renewal.
func (a *app) certificates() (*tunnel.Certificates, error) {
	if a.in != nil {
		return a.in.opened.Certificates, nil
	}
	der, err := os.ReadFile(filepath.Join(a.dir, certFile))
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	tbBytes, err := a.state.TrustBundle()
	if err != nil {
		return nil, err
	}
	tb, _, err := grant.DecodeTrustBundle(tbBytes, grant.TrustBundleHash(tbBytes))
	if err != nil {
		return nil, err
	}
	return tunnel.NewCertificates(a.id, der, tb.BrokerCA, func(der []byte) error {
		return writeFileAtomic(filepath.Join(a.dir, certFile), der, 0o600)
	}, nil)
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// sweepQuestions also runs while no action arrives: quiet connections must not retain ended questions indefinitely.
func (a *app) sweepQuestions(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		a.exec.SweepServiceQuestions(ctx)
		if err := a.st.SweepMCPContinuations(); err != nil {
			a.log.Warn("MCP continuation retention could not be swept")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
