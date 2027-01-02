package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/accounts"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/contentcfg"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/downloads"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/policyreplay"
	"viakelso.com/kelso/gateway/internal/proxyproto"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/stall"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/gateway/internal/twoperson"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webadmin"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/pkg/tunnelwire"
	"viakelso.com/kelso/screen/filter"
)

// Background intervals.
const (
	bindingEvery = time.Minute
	resultsTTL   = 15 * time.Minute
)

type serveFlags struct {
	serviceQuestionRetention time.Duration
	dir, listen, cert, key   string
	tunnelListen             string // optional: the broker tunnel's own TLS listener
	tunnelOrigin             string // the origin brokers dial for it, https://host:port
	proxies                  stringList
	proxyProtocolFrom        []netip.Prefix // peers whose PROXY v2 header names the client (tailscale serve --tcp)
	unboundSessions          bool
	sessionIdle              time.Duration       // web session idle timeout (0: authn's default)
	sessionLifetime          time.Duration       // web session absolute lifetime (0: authn's default)
	accessLimits             tokens.AccessLimits // when an access ends by itself (accesslimits.go)
	adminSessionMax          time.Duration       // the longest admin session (kelso login --admin --ttl) a user may choose
	cliDownloads             string              // optional: a directory of CLI builds, <os>_<arch>/kelso
	notifyPrivate            stringList          // hosts approval notifications may reach on private addresses (ADR-0054)
	rawOff                   stringList          // connectors without raw requests (catalog.UseRawOff)
	maxResponseMiB           uint64              // the largest response body a call returns (tunnelhub.Config.MaxResponse)
	limits                   requestLimits       // what a request may cost the gateway (limits.go)
	tunnelSendTimeout        time.Duration       // how long a frame to a broker may wait to be written (tunnelhub.Config.SendTimeout)
	checkTimeout             time.Duration       // how long Check now waits for the broker's probe (admin.Config.CheckTimeout)
	trustPermissionTTL       time.Duration       // how long an author's looked-up push access is kept (taint.PermissionCache)
	idempotencyRetention     time.Duration       // how long an Idempotency-Key is kept (idempotency.Keys)
	backupDays               *int                // how long the operator keeps backups of broker stores, their keys or the database, nil when they don't say
	auditRetentionDays       int                 // how long the audit log keeps the content of its entries, 0 for ever (audit.Log.PruneBefore)
	applyTimeout             time.Duration       // how long applying a confirmed change set may take (changeset.Config.ApplyTimeout)
	diffTimeout              time.Duration       // how long working out a proposed item's diff may take (changeset.Config.DiffTimeout)
	notifyTune               notifyTuning        // tests only
	accessTTL                time.Duration       // tests only: how long an access token lives (0: tokens' default)
}

func cmdServe(ctx context.Context, args []string, _, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f serveFlags
	fs.StringVar(&f.dir, "state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	fs.StringVar(&f.listen, "listen", env("KELSO_LISTEN", ":8443"), "listen address")
	fs.StringVar(&f.cert, "tls-cert", env("KELSO_TLS_CERT", ""), "TLS certificate chain (PEM); without it, plain HTTP on loopback only")
	fs.StringVar(&f.key, "tls-key", env("KELSO_TLS_KEY", ""), "TLS private key (PEM)")
	fs.StringVar(&f.tunnelListen, "tunnel-listen", env("KELSO_TUNNEL_LISTEN", ""),
		"serve the broker tunnel on its own TLS listener (with --tls-cert); --listen then serves the web and API in "+
			"plain HTTP on loopback, behind a TLS-terminating proxy")
	fs.StringVar(&f.tunnelOrigin, "tunnel-origin", env("KELSO_TUNNEL_ORIGIN", ""),
		"the https origin brokers dial for --tunnel-listen (TCP passthrough to it), e.g. https://gw.example:8443")
	fs.Var(&f.proxies, "trusted-proxy", "CIDR of a reverse proxy whose X-Forwarded-For is trusted (repeatable)")
	ppFrom := stringList(strings.Fields(strings.ReplaceAll(env("KELSO_PROXY_PROTOCOL_FROM", ""), ",", " ")))
	fs.Var(&ppFrom, "proxy-protocol-from",
		"CIDR of a local TCP proxy whose PROXY protocol v2 header names the client, e.g. 127.0.0.1/32 behind "+
			"`tailscale serve --tcp=443 --proxy-protocol=2` (repeatable; KELSO_PROXY_PROTOCOL_FROM, comma-separated)")
	fs.BoolVar(&f.unboundSessions, "insecure-unbound-web-sessions", false,
		"DEVELOPMENT ONLY: also accept web sessions not bound to a DPoP key, so a stolen session cookie alone "+
			"authenticates; never use it in production")
	idle, err := envDuration("KELSO_WEB_SESSION_IDLE", authn.DefaultIdleTimeout)
	if err != nil {
		return err
	}
	lifetime, err := envDuration("KELSO_WEB_SESSION_LIFETIME", authn.DefaultAbsoluteTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.sessionIdle, "web-session-idle", idle,
		"web admin sessions end after this long without activity, 1m to 8h, default 2h (KELSO_WEB_SESSION_IDLE)")
	fs.DurationVar(&f.sessionLifetime, "web-session-lifetime", lifetime,
		"web admin sessions end this long after sign-in, active or not, at most 72h (KELSO_WEB_SESSION_LIFETIME)")
	if f.accessLimits, err = accessLimitsFromEnv(); err != nil {
		return err
	}
	adminMax, err := envDuration("KELSO_ADMIN_SESSION_MAX", tokens.DefaultTopMaxTTL)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.adminSessionMax, "admin-session-max", adminMax,
		"the longest admin session a user may choose when confirming `kelso login --admin` (the default session is "+
			"15m), 15m to 24h, default 8h (KELSO_ADMIN_SESSION_MAX)")
	fs.StringVar(&f.cliDownloads, "cli-downloads", env("KELSO_CLI_DOWNLOADS", ""),
		"directory of kelso CLI builds (<os>_<arch>/kelso, as in a release) the web admin offers for download (KELSO_CLI_DOWNLOADS)")
	f.notifyPrivate = stringList(strings.Fields(strings.ReplaceAll(env("KELSO_NOTIFY_PRIVATE_HOSTS", ""), ",", " ")))
	fs.Var(&f.notifyPrivate, "notify-private-hosts",
		"a host name approval notifications may reach on a private address, e.g. a LAN ntfy server (repeatable; "+
			"KELSO_NOTIFY_PRIVATE_HOSTS, comma-separated)")
	f.rawOff = stringList(strings.Fields(strings.ReplaceAll(env("KELSO_RAW_OFF", ""), ",", " ")))
	fs.Var(&f.rawOff, "raw-off",
		"a connector whose raw HTTP and GraphQL requests are refused on every connection, whatever policies and "+
			"ceilings allow, e.g. slack (repeatable; KELSO_RAW_OFF, comma-separated)")
	maxResp, err := envUint("KELSO_MAX_RESPONSE_MIB", tunnelwire.DefaultMaxResponse>>20)
	if err != nil {
		return err
	}
	fs.Uint64Var(&f.maxResponseMiB, "max-response-mib", maxResp,
		"the largest response body a call returns, in MiB, 1 to 1024, default 20: an HTTP response's body or an MCP "+
			"answer; brokers read no more from a service, and a larger answer fails that call alone "+
			"(response_too_large) (KELSO_MAX_RESPONSE_MIB)")
	if err := f.limits.register(fs); err != nil {
		return err
	}
	sendTmo, err := envDuration("KELSO_TUNNEL_SEND_TIMEOUT", tunnelhub.DefaultSendTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.tunnelSendTimeout, "tunnel-send-timeout", sendTmo,
		"how long the gateway waits for a broker to take one tunnel message (up to 64 KiB of a "+
			"body, or a call with its headers, which --max-header-kib bounds), default 30s: a broker that "+
			"reads nothing for longer loses its session and connects again (KELSO_TUNNEL_SEND_TIMEOUT)")
	checkTmo, err := envDuration("KELSO_CHECK_TIMEOUT", admin.DefaultCheckTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.checkTimeout, "check-timeout", checkTmo,
		"how long Check now waits for the broker's probe of a connection's credential before it reports the broker "+
			"offline, default 25s, at most 2m (a credential change waits the longer of it and 30s); above two of a mail "+
			"connection's sign_in_timeout, so a server the broker can't reach comes back as endpoint_unreachable "+
			"(KELSO_CHECK_TIMEOUT)")
	permTTL, err := envDuration("KELSO_TRUST_PERMISSION_TTL", taint.DefaultPermissionTTL)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.trustPermissionTTL, "trust-permission-ttl", permTTL,
		"how long the gateway keeps an author's push access to a repository, looked up for a policy that trusts "+
			"collaborators (trust: collaborators: true), default 10m; a change of permission on GitHub takes up to "+
			"this long to reach screening, and a failed lookup isn't kept (KELSO_TRUST_PERMISSION_TTL)")
	applyTmo, err := envDuration("KELSO_CHANGE_SET_APPLY_TIMEOUT", changeset.DefaultApplyTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.applyTimeout, "change-set-apply-timeout", applyTmo,
		"how long applying a confirmed change set may take, default 10m: no change of the set starts after it, and a "+
			"set still applying after it (the gateway stopped mid-apply) is reported failed "+
			"(KELSO_CHANGE_SET_APPLY_TIMEOUT)")
	diffTmo, err := envDuration("KELSO_CHANGE_SET_DIFF_TIMEOUT", changeset.DefaultDiffTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.diffTimeout, "change-set-diff-timeout", diffTmo,
		"how long working out one proposed change's diff may take, default 5s: past it the proposal is refused as "+
			"transient, to send again (KELSO_CHANGE_SET_DIFF_TIMEOUT)")
	idemKeep, err := envDuration("KELSO_IDEMPOTENCY_RETENTION", idempotency.DefaultRetention)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.idempotencyRetention, "idempotency-retention", idemKeep,
		"how long the gateway keeps an Idempotency-Key once its request's outcome is final, default 168h (7 days), at least 10m: "+
			"until then a retry sends nothing again and the key can be looked up (KELSO_IDEMPOTENCY_RETENTION)")
	serviceKeep, err := envDuration("KELSO_SERVICE_QUESTION_RETENTION", approvals.DefaultServiceRetention)
	if err != nil {
		return err
	}
	fs.DurationVar(&f.serviceQuestionRetention, "service-question-retention", serviceKeep,
		"how long sealed service questions and results remain after the call ends, default 24h, whole seconds from 1s to 8760h (KELSO_SERVICE_QUESTION_RETENTION)")
	auditKeep := fs.String("audit-retention", env("KELSO_AUDIT_RETENTION", strconv.Itoa(audit.DefaultRetentionDays)),
		"how many days the audit log keeps the content of its entries, default 400, at least 35, or \"keep\" for ever; what "+
			"is dropped never comes back (KELSO_AUDIT_RETENTION)")
	backups := fs.String("backup-days", env("KELSO_BACKUP_DAYS", ""),
		"how many days backups of the broker pools' stores, of their keys and of this database are kept, whichever is longest, 0 if none "+
			"are. Managing apps are told it with each destroyed credential and each deleted workspace; empty: they are told nothing (KELSO_BACKUP_DAYS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *backups != "" {
		days, err := strconv.Atoi(*backups)
		if err != nil || days < 0 || days > maxRetentionDays {
			return fmt.Errorf("--backup-days (KELSO_BACKUP_DAYS) %q: a number of days from 0 to %d", *backups, maxRetentionDays)
		}
		f.backupDays = &days
	}
	if err := f.limits.check(); err != nil {
		return err
	}
	if f.serviceQuestionRetention < time.Second || f.serviceQuestionRetention > 365*24*time.Hour || f.serviceQuestionRetention.Truncate(time.Second) != f.serviceQuestionRetention {
		return errors.New("--service-question-retention: whole seconds from 1s to 8760h")
	}
	if err := idempotency.CheckRetention(f.idempotencyRetention); err != nil {
		return fmt.Errorf("--idempotency-retention %w", err)
	}
	if *auditKeep != "keep" {
		days, err := strconv.Atoi(*auditKeep)
		if err != nil || days < audit.MinRetentionDays || days > maxRetentionDays {
			return fmt.Errorf("--audit-retention (KELSO_AUDIT_RETENTION) %q: a number of days from %d to %d, or keep",
				*auditKeep, audit.MinRetentionDays, maxRetentionDays)
		}
		f.auditRetentionDays = days
	}
	if f.trustPermissionTTL <= 0 {
		return fmt.Errorf("--trust-permission-ttl %s: more than 0", f.trustPermissionTTL)
	}
	if f.applyTimeout <= 0 {
		return fmt.Errorf("--change-set-apply-timeout %s: more than 0", f.applyTimeout)
	}
	if f.diffTimeout <= 0 {
		return fmt.Errorf("--change-set-diff-timeout %s: more than 0", f.diffTimeout)
	}
	if f.tunnelSendTimeout <= 0 {
		return fmt.Errorf("--tunnel-send-timeout %s: more than 0", f.tunnelSendTimeout)
	}
	if f.checkTimeout <= 0 || f.checkTimeout > admin.MaxCheckTimeout {
		return fmt.Errorf("--check-timeout %s: more than 0, at most %s (the longest a broker runs a request)",
			f.checkTimeout, admin.MaxCheckTimeout)
	}
	if err := tunnelwire.CheckMaxResponse(f.maxResponseMiB << 20); err != nil || f.maxResponseMiB > tunnelwire.MaxMaxResponse>>20 {
		return fmt.Errorf("--max-response-mib %d: from %d to %d", f.maxResponseMiB, tunnelwire.MinMaxResponse>>20,
			tunnelwire.MaxMaxResponse>>20)
	}
	if len(f.rawOff) > 0 {
		reg, _, _, err := registry()
		if err != nil {
			return err
		}
		for _, id := range f.rawOff {
			if !reg.Has(id) {
				return fmt.Errorf("--raw-off %q: not a connector", id)
			}
		}
	}
	for _, p := range ppFrom {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("--proxy-protocol-from %q: %w", p, err)
		}
		f.proxyProtocolFrom = append(f.proxyProtocolFrom, pfx.Masked())
	}
	log := slog.New(files.Handler(slog.NewJSONHandler(stderr, nil))) // file secrets never reach the log
	g, err := assemble(ctx, f, log)
	if err != nil {
		return err
	}
	defer g.close()
	return g.serve(ctx, f)
}

// maxRetentionDays is a number of days that no date leaves its range by.
const maxRetentionDays = 36500

// gateway is an assembled gateway.
type gateway struct {
	cfg      config
	st       *store.Store
	idn      *store.Identity    // the identity side
	live     *managed.Standings // the live check of managed workspaces
	lease    *store.Lease       // shows other gateways on the database that this process runs
	authn    *authn.Service     // its audit outbox is delivered in the background (RunOutbox)
	upstream *upstream.Service  // its rechecks forget a person another process deprovisioned (LISTEN upstream_ended)
	log      *slog.Logger
	identity *system.Identity
	bound    system.BoundKeys
	hub      *tunnelhub.Hub
	audit    *audit.Log
	keepDays int                 // how long the log keeps the content of its entries, 0 for ever
	mcpUsage *opruntime.UsageLog // the calls to MCP servers with a daily limit
	jobs     *jobs.Runner        // the background work of every workspace
	removal  *removal.Remover    // the deletions of workspaces
	accounts *accounts.Remover
	managed  *managed.Workspaces
	connect  *managed.ConnectSessions
	inUse    core.InUse     // whether background work may use a workspace, and under which numbers
	keys     *keys.Manager  // ExpireRetired in the sweep
	rewrap   *rewrap.Runner // the re-wrap jobs of rotated data keys, in the sweep (ADR-0053)
	clock    core.Clock
	approve  *approvals.Service
	notify   *notify.Service // approval notifications (ADR-0054)
	events   *events.Queue   // subscriptions and the event queue
	idem     *idempotency.Keys
	calls    *pipeline.Pipeline
	starts   *callstart.Records
	admin    *admin.Admin    // its periodic work: the OAuth flow sweep
	team     *team.Service   // Reconcile, at start and in the sweep
	watches  *events.Watches // watches, their sources and the intake of broker batches
	sources  *events.Sources
	intake   *events.Intake
	tokens   *tokens.Service
	mcp      *mcpserver.Server
	cursors  opruntime.CursorKeys
	values   opruntime.CursorKeys // sealed values (kit.ValueSealer)
	tags     opruntime.ContentTagKeys
	taint    *taint.Tracker // taint by provenance
	apps     *apps.Registry // app clients and consent
	children *tokens.ChildSessions
	content  *content.Service // withheld values and their release
	browsers *browsers.Service
	files    *files.Wired   // handles, the fleet row, the memory budget
	keeper   *keeper.Keeper // renews the items kelso keeps alive (pseudo-drafts), in the sweep
	handler  http.Handler
	bodies   *reqbody.Guard // the request limits, around handler and tunnelHandler
	proxies  []netip.Prefix // whose X-Forwarded-For names the client (--trusted-proxy)
	// With serve --tunnel-listen: the tunnel's origin, the identity view that binds TLS for it and its handler.
	tunnelOrigin   string
	tunnelIdentity *system.Identity
	tunnelHandler  http.Handler
	ownSPKI        [][]byte
	certPrivate    bool // no authority the system knows vouches for cert

	certMu sync.RWMutex
	cert   *tls.Certificate
}

func (g *gateway) close() {
	if g.idn != nil {
		g.idn.Close()
	}
	g.st.Close()
}

// registry registers every first-party connector with its manifest; it also returns the registered sources (the
// watch kinds are built from them).
func registry() (*catalog.Registry, *policy.TargetCanon, []catalog.Source, error) {
	conns := []kit.Connector{github.Connector(), slack.Connector(), google.Connector()}
	conns = append(conns, atlassian.Connector()) // Jira and Confluence
	conns = append(conns, linear.Connector())
	conns = append(conns, gitlab.Connector())
	conns = append(conns, notion.Connector())
	conns = append(conns, mattermost.Connector())
	conns = append(conns, telegram.Connector())
	conns = append(conns, mail.Connector()) // 32 Mail, ADR-0060
	var srcs []catalog.Source
	for _, c := range conns {
		mf, err := manifests.Get(c.ID, c.Major)
		if err != nil {
			return nil, nil, nil, err
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			return nil, nil, nil, err
		}
		raw, err := manifests.Messages(c.ID)
		if err != nil {
			return nil, nil, nil, err
		}
		msgs := map[string]manifest.Messages{}
		for loc, b := range raw {
			if msgs[loc], err = manifest.DecodeMessages(b); err != nil {
				return nil, nil, nil, fmt.Errorf("connector %s: messages/%s.json: %w", c.ID, loc, err)
			}
		}
		srcs = append(srcs, catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest, Messages: msgs})
	}
	reg, err := catalog.NewRegistry(srcs...)
	return reg, policy.NewTargetCanon(conns...), srcs, err
}

// assemble wires every service of the gateway.
func assemble(ctx context.Context, f serveFlags, log *slog.Logger) (*gateway, error) {
	sd := state{dir: f.dir, kms: awskms.Options{Patience: servePatience, Waiting: func(err error) {
		log.Warn("waiting for the key service that seals the keyring", "err", err.Error())
	}}}
	cfg, ok, err := sd.loadConfig()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no gateway state in %s: set KELSO_STATE_DIR (an install's is in etc/gateway/gateway.env), "+
			"or run kelso-gateway init to set up a new gateway", f.dir)
	}
	kr, err := sd.keyring(ctx, false, "")
	if err != nil {
		return nil, err
	}
	if service, key, ok := kr.SealedBy(); ok {
		log.Info("opened the sealed keyring", "service", service, "key", key)
	}
	dsn, err := secretEnv("KELSO_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	if dsn == "" {
		return nil, errors.New("KELSO_DATABASE_URL or KELSO_DATABASE_URL_FILE (the kelso_app role) is required")
	}
	clock := core.SystemClock{}
	identity, err := system.LoadIdentity(ctx, kr, sd.chain(), cfg.Origin, clock)
	if err != nil {
		return nil, err
	}
	st, err := openStore(ctx, dsn)
	if err != nil {
		return nil, err
	}
	// The identity pool: accounts, their passkeys and web sessions, as the install's identity role. The gateway refuses
	// to start when its origin isn't the instance's (account passkeys are bound to it).
	idn, err := identityFromEnv(ctx, st)
	if err != nil {
		st.Close()
		return nil, err
	}
	if err := checkInstance(ctx, idn, cfg); err != nil {
		idn.Close()
		st.Close()
		return nil, err
	}
	g := &gateway{cfg: cfg, st: st, idn: idn, log: log, identity: identity, bound: sd.boundKeys()}
	if f.tunnelListen != "" || f.tunnelOrigin != "" {
		if f.tunnelListen == "" || f.tunnelOrigin == "" || f.cert == "" || f.key == "" {
			g.close()
			return nil, errors.New("--tunnel-listen needs --tunnel-origin and --tls-cert/--tls-key (the tunnel is end-to-end TLS)")
		}
		o, err := gatewayid.CanonicalOrigin(f.tunnelOrigin)
		if err != nil || o == cfg.Origin {
			g.close()
			return nil, fmt.Errorf("--tunnel-origin must be an https origin other than %s", cfg.Origin)
		}
		g.tunnelOrigin = o
	}
	// Workspace keys live in the database, wrapped by the keyring's root key (ADR-0046); the keyring keeps only the
	// deployment's own keys.
	if err := checkKeyModel(ctx, kr, sd.dir, cfg.Workspace); err != nil {
		g.close()
		return nil, err
	}
	if err := g.wire(ctx, sd, keys.Envelope(kr, st), f, clock); err != nil {
		g.close()
		return nil, err
	}
	return g, nil
}

func (g *gateway) wire(ctx context.Context, sd state, kr keywrap.KeyWrapper, f serveFlags, clock core.Clock) error {
	cfg, st, log := g.cfg, g.st, g.log
	g.clock = clock
	u, err := url.Parse(cfg.Origin)
	if err != nil {
		return err
	}
	km := keys.New(st, kr)
	g.keys = km
	// A workspace created by an earlier release gets the key purposes added since (event-queue, event-cursor).
	if err := km.Ensure(ctx, cfg.Workspace); err != nil {
		return err
	}
	pins, err := audit.NewFilePins(sd.path("audit-pins"), km)
	if err != nil {
		return err
	}
	g.keepDays = f.auditRetentionDays
	if g.live, err = managed.NewStandings(ctx, st, g.idn, cfg.Workspace, clock); err != nil { // refuses a half-restored database
		return err
	}
	g.inUse = g.live.InUse
	inUse := func(ctx context.Context, wsp core.WorkspaceID) (core.Begun, bool, error) { return g.inUse(ctx, wsp) }
	wakeNotify := func(wsp core.WorkspaceID) { g.jobs.Wake(notifyJob, wsp) }
	acfg := audit.Config{Host: u.Host, Pins: pins, OnError: func(err error) { log.Error("audit", "err", err.Error()) },
		Appended: func(wsp core.WorkspaceID) { g.jobs.Happened(wsp) }}
	if err := e2eAuditOptions(&acfg, log); err != nil {
		return err
	}
	alog, err := audit.New(st, km, acfg)
	if err != nil {
		return err
	}
	g.audit = alog
	if g.removal, err = removal.New(removal.Config{Home: cfg.Workspace, Store: st, Identity: g.idn, Audit: alog, Pins: pins, Keys: km,
		// g.hub, g.browsers, g.approve and g.keeper are set below, before the first round.
		EndStore: func(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
			if err := g.hub.EndStore(ctx, wsp); err != nil {
				return false, err
			}
			at, err := g.hub.WorkspaceStoresEnded(ctx, wsp)
			return at != nil, err
		},
		DeleteProfiles: func(ctx context.Context, wsp core.WorkspaceID, host string, deletion int64) (int, error) {
			return g.browsers.DeleteProfiles(ctx, wsp, host, deletion)
		},
		Withdraw: func(ctx context.Context, wsp core.WorkspaceID, ids []string) error {
			return g.approve.WithdrawAll(ctx, wsp, ids, "system", "the workspace is being deleted")
		},
		Drafts: func(ctx context.Context, wsp core.WorkspaceID, last bool) (int, error) {
			return g.keeper.EndAll(ctx, wsp, last)
		},
		Wake: func() { g.jobs.Wake(deletionJob, cfg.Workspace) },
		Log:  log}); err != nil {
		return err
	}
	if g.accounts, err = accounts.New(accounts.Config{Home: cfg.Workspace, Store: st, Identity: g.idn, Log: log}); err != nil {
		return err
	}
	background := g.backgroundJobs(alog)
	if err := e2eJobOptions(background, log); err != nil {
		return err
	}
	if g.jobs, err = jobs.New(g.backgroundConfig(), background...); err != nil {
		return err
	}
	if g.rewrap, err = newRewrapRunner(st, km, alog, pins, true, clock, log); err != nil {
		return err
	}
	// The app registry pauses an app's watches and deletes its subscriptions, and the watches with them; the taint tracker and the queue ask it
	// whether an app is interactive. It needs the queue, and the watches are built late (they need the catalog and the
	// runtime), so the tracker and the queue reach it, and it reaches the watches, through refs set below, before
	// anything is served.
	appsRef, watchesRef := &appRegistryRef{}, &watchServiceRef{}
	if g.taint, err = taint.New(taint.Config{Tx: st.WithWorkspace, Audit: alog, Apps: appsRef, Clock: clock}); err != nil {
		return err
	}
	if g.events, err = events.NewQueue(events.QueueConfig{Store: st, Keys: km, Wrapper: kr, Audit: alog,
		Taints: g.taint, Apps: appsRef, Clock: clock, Log: log,
		Queued: func(wsp core.WorkspaceID) { g.jobs.Wake(eventsJob, wsp) },
		Reader: func(wsp core.WorkspaceID) { g.jobs.Wake(watchJob, wsp) }}); err != nil {
		return err
	}
	reg, targets, srcs, err := registry()
	if err != nil {
		return err
	}
	wkinds, err := events.NewWatchKinds(srcs...)
	if err != nil {
		return err
	}
	marks := writeMarks(srcs, clock)
	// The tunnel hub replays a connecting broker's sources and hands its batches to the intake; the intake needs
	// the pipeline, which needs the hub, so the hub gets it through intakeRef (set below, before anything is served).
	if g.sources, err = events.NewSources(events.SourceConfig{Tx: st.WithWorkspace, Kinds: wkinds, Audit: alog, Clock: clock,
		Log: log, InUse: inUse}); err != nil {
		return err
	}
	intake := &intakeRef{}
	tp, err := twoperson.New(twoperson.Config{Store: st, Audit: alog, Clock: clock}) // the two-person rule
	if err != nil {
		return err
	}
	pstore := policy.NewStore(policy.StoreConfig{WithWorkspace: st.WithWorkspace, Clock: clock, Audit: alog, Targets: targets, Log: log,
		Gate: tp})
	// Change sets and setup mode (30 Agent-driven setup). The opener's web session and passkeys are the account's, read
	// through authn once it exists.
	accountsRef := &authnRef{}
	sets := changeset.New(changeset.Config{Tx: st.WithWorkspace, Audit: alog, Events: g.events, Clock: clock,
		ApplyTimeout: f.applyTimeout, DiffTimeout: f.diffTimeout, Sessions: accountsRef, Passkeys: accountsRef})
	pstore.UseFieldMaps(contentcfg.FieldMaps(reg))
	covers := contentcfg.Covers(reg)
	pstore.UseCovers(covers)
	pstore.UseConnectorLocks(contentcfg.Locks(reg))
	engine := policy.NewEngine(pstore, policy.WithTargetCanon(targets), policy.WithCovers(covers))
	pools := brokerpools.New(g.idn)
	hcfg := tunnelhub.Config{Tx: st.WithWorkspace, Locators: g.idn, Pools: pools, StoreEnrolled: g.storeEnrolled, Data: km, Grant: km,
		ServiceQuestions: mcpwire.Protocol, ServiceQuestionRetention: f.serviceQuestionRetention,
		QuestionRun: func(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64) error {
			defer g.jobs.Wake(leftJob, wsp) // it ends the calls
			return g.approve.ServiceBrokerRun(ctx, wsp, broker, run)
		},
		QuestionEnd: func(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, notice *brokerv1.ServiceQuestionEnd) error {
			defer g.jobs.Wake(leftJob, wsp)
			return g.approve.ServiceQuestionEnded(ctx, wsp, broker, run, notice)
		},
		GID: g.identity.GID(), State: routing.NewState(st.WithWorkspace, clock).WithAudit(alog), Instance: "gateway", Clock: clock, Log: log, Audit: alog,
		Intake: intake, Sources: g.sources, OAuthCallback: cfg.Origin + httpapi.OAuthCallbackPath,
		MaxResponse: f.maxResponseMiB << 20, MaxRequest: f.limits.brokerRequestMiB << 20, MaxHeaders: f.limits.headerKiB << 10,
		SendTimeout: f.tunnelSendTimeout, Presence: func(wsp core.WorkspaceID) {
			g.jobs.Wake(statesJob, wsp)
			g.jobs.Wake(keptJob, wsp) // what waited for the broker to end it
		}}
	if err := e2eHubOptions(&hcfg, log); err != nil {
		return err
	}
	hub, err := tunnelhub.New(hcfg)
	if err != nil {
		return err
	}
	g.hub = hub
	g.sources.SetTunnel(hub)
	conns := routing.NewConnections(st.WithWorkspace)
	cat := catalog.New(reg, conns, nil)
	cat.UseRawOff(f.rawOff)
	members := team.NewMembership(st) // who may see a connection
	cat.UseMembership(members)
	cat.UseConsents(consents.New(st.WithWorkspace))
	// policy test and apply replay the recent raw decisions the audit log can rebuild exactly (07 Dry run).
	pstore.UseReplay(policyreplay.Source{Audit: alog, Connections: cat})
	// A per-action override is judged against its op's categories now, not only the ones it records (30).
	pstore.UseOpCategories(func(ctx context.Context, wsp core.WorkspaceID) (policy.OpIndex, error) {
		ix, err := cat.OpCategories(ctx, wsp)
		return policy.NewOpIndex(ix), err
	})
	stepUp := &stepUpRef{}
	clients := tokens.DefaultClients()
	appReg, err := apps.New(apps.Config{Tx: st.WithWorkspace, Audit: alog, Clock: clock, Issuer: cfg.Origin, Log: log,
		Watches: watchesRef, Subscriptions: g.events, Events: g.events, Connector: reg.Has})
	if err != nil {
		return err
	}
	appsRef.AppRegistry, g.apps = appReg, appReg
	g.children = tokens.NewChildSessions(tokens.ChildConfig{Taints: g.taint, Audit: alog, Clock: clock})
	// The workspace's upstream OIDC relying party (sign-in, links, the recheck backstop of token refreshes and of the
	// sessions it admitted). Its passkey directory only answers whether a user still has a passkey, so it has its own
	// instance over the same stores.
	updir, err := authn.NewDirectory(st, g.idn, "", log)
	if err != nil {
		return err
	}
	// The relying party asks the confirmation method of the workspace's Confirmer (set once it exists, below).
	confirmer := &confirmerRef{}
	uproots, err := upstreamRoots()
	if err != nil {
		return err
	}
	up, err := upstream.New(upstream.Config{Workspace: cfg.Workspace, Store: st, Keys: km, Audit: alog,
		PublicOrigin: strings.TrimSuffix(cfg.Origin, "/"), Confirmer: confirmer, Passkeys: updir, RootCAs: uproots,
		Clock: clock, Log: log, Rule: tp}) // a weakening waits for a second owner or admin
	if err != nil {
		return err
	}
	g.upstream = up
	// The workspace's Confirmer, both methods, for the relying party, authn's step-ups and links, and the approval
	// service; it is wired to the approval and passkey services once they exist (below). It also holds the confirmation
	// settings held under the two-person rule's terms, the floor passkey (whether a user has a passkey, which step-ups
	// are floor actions), and a first passkey held under it (authn's RegistrationGate).
	conf, err := confirm.New(confirm.Config{Workspace: cfg.Workspace, Store: st, Upstream: up, Audit: alog, Clock: clock, Log: log,
		Directory: updir, Rule: tp, Floor: floorRoutes(pstore).Classify})
	if err != nil {
		return err
	}
	confirmer.c = conf
	managing, err := managed.New(managed.Config{Identity: g.idn, Home: cfg.Workspace, Connectors: connectorIDs(srcs), Clock: clock, Log: log})
	if err != nil {
		return err
	}
	g.managed = managed.NewWorkspaces(managing, st, provisionKeys(km), pstore, g.removal)
	g.managed.UseStores(hub, g.jobs)
	tok, err := tokens.New(tokens.Config{Issuer: cfg.Origin, Clients: clients, TopMaxTTL: f.adminSessionMax,
		DeviceRequests: f.limits.deviceRequests, AccessTTL: f.accessTTL},
		tokens.Deps{Store: st, Keys: km, Clock: clock, Audit: alog, StepUp: stepUp,
			Apps: appReg, Children: content.HandedEvents(g.children), Upstream: up, Managed: g.live, ManagingApps: managing, Locators: g.idn, Log: log,
			CatalogChanged: g.catalogChanged, Policies: pstore})
	if err != nil {
		return err
	}
	g.tokens = tok
	limiter := tokens.NewAccessLimiter(st, alog, clock.Now).Under(tp)
	if err := g.askAccessLimits(ctx, cfg.Workspace, limiter, f.accessLimits); err != nil {
		return err
	}
	if f.unboundSessions {
		log.Warn("insecure-unbound-web-sessions: web sessions without a DPoP key are accepted (development only)")
	}
	// Web sessions are bound to the browser's DPoP key (22 Authentication to the API); a proof that lacks the current
	// server nonce is answered with use_dpop_nonce and a fresh DPoP-Nonce.
	dpop := httpapi.NonceSignal(tok.ProofVerifier(cfg.Workspace), func(err error) bool { return errors.Is(err, tokens.ErrDPoPNonce) })
	an, err := authn.New(authn.Config{Workspace: cfg.Workspace, Store: st, Identity: g.idn, Log: log, Audit: alog, Keys: km, DPoP: dpop,
		AllowUnboundSessions: f.unboundSessions, IdleTimeout: f.sessionIdle, AbsoluteTimeout: f.sessionLifetime, Clock: clock, TopClients: tokens.TopLevelClients(clients),
		StepUpDetails: upstreamStepUpDetails(up, stepUpDetails(policyStepUpDetails(pstore, sets, appReg, tok, func() *admin.Admin { return g.admin }), func() *notify.Service { return g.notify })),
		Upstream:      up, Confirmer: conf, RegistrationGate: conf})
	if err != nil {
		return err
	}
	stepUp.s, accountsRef.s, g.authn = an, an, an
	access := func(ctx context.Context, p core.Principal) (core.Principal, error) {
		if p.WebSession != "" {
			return an.Current(ctx, p)
		}
		return tok.Current(ctx, p)
	}
	g.events.SetAccess(access)
	g.events.SetUsed(tok.Used)
	hub.SetApprovers(an.Approvers) // 26 Pinned approvers: RegisterResult and Welcome carry the owners' passkeys
	callers := callersNow{an: an, tok: tok}
	signer := grantSigner{km: km, home: cfg.Workspace, may: tok.MaySign, lives: callers.lives}
	previews := &laterPreviews{} // the content release renders its previews; set below
	g.lease = g.idn.NewLease()
	results := pipeline.NewResults(clock, resultsTTL, 10000)
	decisionClients, err := managed.NewDecisionClients(managed.DecisionConfig{Registry: managing, Store: st, Live: g.live, Ordinary: appReg, Issuer: cfg.Origin, KeysSeen: appReg.RecordManagedDecisionKeys})
	if err != nil {
		return err
	}
	apr, err := approvals.New(approvals.Config{Lease: g.lease, Store: st, Keys: km, Passkeys: an, Policy: engine, Tokens: tok, Standing: tok.Standing,
		ServiceRetention: f.serviceQuestionRetention,
		MayChangeConnection: func(ctx context.Context, p core.Principal, con core.ConnectionID) error {
			return g.admin.MayChangeConnection(ctx, p, con)
		},
		QuestionVisible: func(ctx context.Context, p core.Principal, a core.Approval, pending mcpwire.Pending) error {
			return g.calls.ServiceQuestionVisible(ctx, p, a, pending)
		},
		Events: wakingSink{EventSink: g.events, wake: wakeNotify}, Taint: g.taint.Current, Taints: g.taint, Previews: previews, InternalOps: append(append(append(append([]string{content.OpName, core.OpBrowserOpenName}, twoperson.OpNames()...), confirm.OpNames()...), upstream.OpNames()...), append(admin.OpNames(), tokens.LimitOpNames()...)...),
		RuleOps: ruleOps(), Approvers: approvals.NewResolver(st),
		MemberRuleOps: confirm.RuleOps(), // a member asks for their own first passkey
		Brokers:       hub, Audit: alog, Clock: clock, InUse: inUse, Log: log,
		Directory: an.Directory(), Sessions: an, // account passkeys, web sessions on the identity side
		Confirmer: conf, Verifier: conf,
		Access:    g.events,
		Recording: results.Recording, Connection: cat.Connection,
		Clients: decisionClients}) // 35 Client approvals
	if err != nil {
		return err
	}
	g.approve = apr
	g.events.SetApprovals(apr) // an app's approval inbox: its events are checked per reader at delivery (35)
	conf.Wire(apr, an)
	tp.Use(apr, pstore)
	if g.notify, err = notify.New(notify.Config{Store: st, Keys: km, Pending: apr, Accesses: tok, Notifier: f.notifier(), Audit: alog,
		Origin: cfg.Origin, Clock: cmp.Or(f.notifyTune.clock, clock), Log: log,
		Wake: wakeNotify}); err != nil {
		return err
	}
	g.cursors, g.values, g.tags = cursorKeys{km, cursorKeyLabel}, cursorKeys{km, valueKeyLabel}, contentTagKeys{km}
	if g.files, err = files.Wire(files.WireConfig{Tx: st.WithWorkspace, Workspace: cfg.Workspace, Instance: files.InstanceName(), Release: version, Keys: km, Wrapper: kr, Hub: hub, Namer: alog, Sniffer: files.Sniffer{}, Clock: clock, Rules: engine, Issuer: cfg.Origin, Sessions: an,
		// file.staged and file.stage_deleted (25 Audit); the name only as its length and keyed hash.
		OnStaged: func(ctx context.Context, p core.Principal, f core.StageFacts) {
			e := audit.StagedEntry(ctx, alog, p, f, clock.Now())
			if err := st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error { return alog.Append(ctx, q, e) }); err != nil {
				log.Error("audit append", "err", err.Error())
			}
		},
		OnStageDeleted: func(ctx context.Context, wsp core.WorkspaceID, id core.StageID, why core.StageDeleteReason) {
			e := audit.StageDeletedEntry(wsp, id, why, clock.Now())
			if err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return alog.Append(ctx, q, e) }); err != nil {
				log.Error("audit append", "err", err.Error())
			}
		}}); err != nil {
		return err
	}
	g.mcpUsage = opruntime.NewUsageLog(st.WithWorkspace, log)
	var screenReads *pipeline.Pipeline // declared reads are screened and decided by the pipeline, built below
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: conns, Router: hub, Signer: signer,
		Approvals: apr, Brokers: brokerKeys{tx: st.WithWorkspace}, Cursors: g.cursors, Values: g.values, ContentTags: g.tags, Clock: clock, Issuer: cfg.Origin,
		Usage: g.mcpUsage, Sensitive: engine,
		HostsApp: func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
			return g.admin.HostsApp(ctx, wsp, con) // set below, before anything is served
		},
		Files:   g.files.Runtime,
		Uploads: &opruntime.Uploads{Stages: g.files.Stages, JKT: g.files.Handles.JKT, Router: hub}, // UP
		OnReceiptError: func(_ core.WorkspaceID, brk core.BrokerID, call core.CallID, err error) {
			log.Warn("receipt", "broker", string(brk), "call", string(call), "err", err.Error())
		},
		OnGrantKept: func(_ core.WorkspaceID, brk core.BrokerID, call core.CallID, refusal string, err error) {
			log.Warn("approved grant kept counted: refusal not proved by its receipt", "broker", string(brk),
				"call", string(call), "refusal", refusal, "err", err.Error())
		},
		// Declared reads are audited each in its own transaction; a preview's op reads are screened by the pipeline
		// (set below, before anything is served).
		Audit: func(ctx context.Context, e core.AuditEntry) error {
			return st.WithWorkspace(ctx, e.Workspace, func(q *store.Queries) error {
				if e.ID != "" {
					call, _ := e.Fields["call"].(string)
					entered, err := q.CallStartEntered(ctx, string(e.Workspace), e.ID, call)
					if err != nil || entered {
						return err
					}
				}
				return alog.Append(ctx, q, e)
			})
		},
		Screen: opruntime.ReadScreenFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID, op string, v int,
			out json.RawMessage) (json.RawMessage, error) {
			return screenReads.ScreenRead(ctx, p, con, op, v, out)
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID, op string,
			v int, in json.RawMessage) error {
			return screenReads.AuthorizeRead(ctx, p, con, op, v, in)
		}),
		DownloadReads: opruntime.DownloadReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID,
			op string, v int, in json.RawMessage) error {
			return screenReads.AuthorizeDownloadRead(ctx, p, con, op, v, in)
		}),
		// A write's declared reads are authorized as part of the write.
		WriteReads: opruntime.WriteReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID,
			op string, v int, in json.RawMessage, write map[string][]string) (bool, error) {
			return screenReads.AuthorizeWriteRead(ctx, p, con, op, v, in, write)
		}),
		// A download's metadata read or a write's declared read holding an item the filter withholds whole (auth_mail)
		// is withheld_by_filter.
		FileItems: opruntime.FileItemScreenFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID,
			op string, v int, out json.RawMessage) error {
			return screenReads.RefuseFilteredItem(ctx, p, con, op, v, out)
		})})
	if err != nil {
		return err
	}
	// The taint decorators, with the trust and modes of the active policy.
	tg := taint.Hooks{Tracker: g.taint, Settings: contentcfg.NewTaintSettings(pstore),
		Identities: taint.CatalogIdentities{Connections: conns, Registry: reg},
		// 10 Source trust: collaborators' push access, the caller's own read of the connector's trust read op.
		Permissions: &taint.PermissionCache{Inner: rt, TTL: f.trustPermissionTTL, Clock: clock, Log: log}}
	// The withheld store and content release (kelso.content.release@1).
	if g.content, err = content.New(content.Config{Tx: st.WithWorkspace, Keys: km, Audit: alog, Approvals: apr,
		Policy: tg.Policy(engine), Connections: conns, Manifest: reg.Manifest, Taints: g.taint, Raise: g.taint, Filter: filter.New(), Clock: clock,
		Log: log, Filters: contentcfg.New(contentcfg.Config{Policies: pstore, Connections: conns, Issuer: cfg.Origin}),
		MaxResponse: g.hub.MaxResponse()}); err != nil { // the largest kept value follows the response size
		return err
	}
	previews.src = g.content
	ownTokens := pipeline.SecretCheck{Issuer: cfg.Origin} // kelso's own tokens never leave
	var proxies []netip.Prefix
	for _, p := range f.proxies {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("--trusted-proxy %q: %w", p, err)
		}
		proxies = append(proxies, pfx)
	}
	// Browser sessions (38). Hosts enrol with the hub and are let in by their certificates.
	if g.browsers, err = browsers.New(browsers.Config{Workspace: cfg.Workspace, Tx: st.WithWorkspace, Tokens: tok, Members: members, Sessions: an, PersonTokens: tok,
		Policy: tg.Policy(engine), Policies: pstore, Approvals: apr, Taints: g.taint, Outbound: ownTokens, Audit: alog, Clock: clock, Log: log,
		Leased: func() { g.jobs.Wake(browsersJob, cfg.Workspace) },
		Origin: cfg.Origin, Proxies: proxies, Host: g.hub.HostIn(cfg.Workspace), Renew: g.hub.RenewHost, Instance: files.InstanceName(),
		Instances: func(ctx context.Context, q *store.Queries) ([]string, error) { // those whose word a cut waits for
			return q.GatewayInstancesSeen(ctx, string(cfg.Workspace), clock.Now().Add(-files.FleetLive))
		}}); err != nil {
		return err
	}
	limitsOp := &laterOp{} // the workspace settings run a held raise of the approval limits; set once they exist
	if g.idem, err = idempotency.New(st.WithWorkspace, clock, f.idempotencyRetention); err != nil {
		return err
	}
	if g.starts, err = callstart.New(callstart.Config{Store: st, Lease: g.lease, Audit: alog, Approvals: apr, Keys: g.idem, Clock: clock, Log: log}); err != nil {
		return err
	}
	pl, err := pipeline.New(pipeline.Config{Catalog: cat, Used: tok.Used, Runtime: tg.Runtime(rt), Planner: rt, Policy: tg.Policy(engine), Approvals: apr,
		ServiceQuestions: apr, DropQuestion: hub.DropServiceQuestion,
		Filter: tg.Filter(filter.New()),
		Taints: g.taint, Delimiter: tg.Delimiter(),
		Withheld: g.content, InternalOps: tp.With(conf.With(mergeOps(g.content.Ops(), g.browsers.Ops(), up.Ops(), limiter.Ops(), core.InternalOps{core.OpSettingsLimits: limitsOp}))),
		FieldMaps: cat, Audit: alog, Tx: st.WithWorkspace, Clock: clock, Results: results,
		Stands:         callers.stands,
		Outbound:       ownTokens,
		FilterConfig:   contentcfg.New(contentcfg.Config{Policies: pstore, Connections: conns, Issuer: cfg.Origin}),
		Writes:         marks,
		Keeps:          keeper.Store{Tx: st.WithWorkspace},       // kept items (pseudo-drafts)
		RawConnections: cat, RawClassifier: rt, Patterns: engine, // Raw requests
		MCPServers: rt, Pins: engine, // vendor MCP tools
		Consents:     consents.New(st.WithWorkspace),
		MaxResponse:  int64(f.maxResponseMiB) << 20, //nolint:gosec // G115: checked by CheckMaxResponse
		Stages:       g.files.Stages,                // UP
		Activity:     pipeline.StoreActivity{},      // connection health: each call's outcome on its connection
		Starts:       g.starts,                      // each call is recorded before its first request leaves
		OnAuditError: func(err error) { log.Error("audit append", "err", err.Error()) },
		OnLateError: func(call core.CallID, step pipeline.Step, err error) {
			log.Error("call failed after the service answered", "call", string(call), "step", string(step), "err", err.Error())
		}})
	if err != nil {
		return err
	}
	screenReads, g.calls = pl, pl
	if g.keeper, err = keeper.New(keeper.Config{Items: keeper.Store{Tx: st.WithWorkspace}, Renewer: pl, ReconcilePolicies: pstore.ReconcileAbandoned,
		Lineage: g.tokens, Notifier: g.notify, Clock: clock, Log: log, InUse: inUse, MayEnd: g.live.MayEnd, MayKeep: g.live.MayKeep,
		Reachable: func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) keeper.Reach {
			if _, err := hub.Pick(ctx, wsp, con); err == nil {
				return keeper.Here
			}
			reach := keeper.Away
			if err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				rows, err := q.ConnectionGet(ctx, string(wsp), string(con))
				if err != nil || len(rows) != 1 {
					return err
				}
				if rows[0].BrokerID == nil {
					reach = keeper.Gone // no broker has the credential, and none will get it
					return nil
				}
				brokers, err := q.BrokerGet(ctx, string(wsp), *rows[0].BrokerID)
				if err == nil && len(brokers) == 1 {
					reach = keeper.ReachOf(brokers[0], clock.Now())
				}
				return err
			}); err != nil {
				log.Warn("keeper: reading a connection's broker", "connection", string(con), "err", err.Error())
				return keeper.Elsewhere // nothing is decided on an answer the database didn't give
			}
			return reach
		},
		Audit: alog.Append,
		// g.admin is set below, before the first sweep.
		TellBroker: func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
			return g.admin.TellBroker(ctx, wsp, con)
		},
		Connected: hub.Connected}); err != nil {
		return err
	}
	fetcher, err := wireFileFetch(g, st, cat, rt, tg, engine, pl, alog, clock) // GET /v1/files/{handle}
	if err != nil {
		return err
	}
	if g.intake, err = events.NewIntake(events.IntakeConfig{InUse: inUse, Tx: st.WithWorkspace, Kinds: wkinds, Catalog: cat, Screen: pl,
		Sink: g.events, Audit: alog, Clock: clock, Log: log, Writes: marks,
		Withheld: g.content}); err != nil {
		return err
	}
	intake.in = g.intake
	if g.watches, err = events.NewWatches(events.WatchConfig{Tx: st.WithWorkspace, Kinds: wkinds, Catalog: cat,
		Describer: rt, Policy: engine, Standing: tok.Standing, PolicyVersion: pstore.DecidingVersion,
		Sources: g.sources, Audit: alog, Apps: appReg, Events: g.events, Clock: clock,
		Log: log, InUse: inUse, Ceiling: g.live.Ceiling}); err != nil {
		return err
	}
	watchesRef.WatchService = g.watches
	g.events.SetWatches(g.watches, g.sources)
	adm, err := admin.New(admin.Config{Workspace: cfg.Workspace,
		OAuthWorkspace: func(ctx context.Context, brk core.BrokerID) (core.WorkspaceID, error) {
			wsp, err := pools.WorkspaceForBroker(ctx, brk)
			if errors.Is(err, brokerpools.ErrUnknown) {
				return cfg.Workspace, nil
			}
			return wsp, err
		}, Tx: st.WithWorkspace, Hub: hub, Registry: reg, Policy: pstore,
		Audit: alog, Grants: signer, Origin: cfg.Origin, TunnelOrigin: g.tunnelOrigin, GID: g.identity.GID(), Clock: clock,
		Owners: an, HandOffs: an, Log: log, Events: g.events, Apps: appReg, CheckTimeout: f.checkTimeout, CatalogChanged: g.catalogChanged, Rule: tp, Drafts: g.keeper, Histories: cat.Histories, Hosts: hub, Cut: g.browsers.CutEverywhere,
		Managed: func(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
			c, err := g.live.Ceiling(ctx, wsp)
			return c != nil, err
		}})
	if err != nil {
		return err
	}
	g.admin = adm
	g.connect, err = managed.NewConnectSessions(managed.ConnectConfig{Workspaces: g.managed, Keys: km, Standings: g.live, Port: adm.ConnectPort(), Audit: alog, Origin: cfg.Origin})
	if err != nil {
		return err
	}
	limitsOp.op = adm.Ops()[core.OpSettingsLimits]
	teams, err := team.New(team.Config{Store: st, Identity: g.idn, Audit: alog, Hub: hub, Watches: g.watches, Subscriptions: g.events,
		Origin: cfg.Origin, Clock: clock, Log: log, Reassigner: apr, Drafts: g.keeper, Destroy: adm.OrderDestroyed, TwoPerson: tp, Account: adm.Account, CatalogChanged: g.catalogChanged})
	if err != nil {
		return err
	}
	g.team = teams
	g.managed.UsePeople(teams)
	g.managed.UseConnections(adm)
	tp.UseTeam(teams)    // approved member changes
	an.UseInvites(teams) // joining by invite
	disc, err := system.NewDiscovery(system.DiscoveryConfig{Identity: g.identity, Log: alog, Tx: st.WithWorkspace,
		Issuer: cfg.Origin, Version: version})
	if err != nil {
		return err
	}
	refusals := func(ctx context.Context, e core.AuditEntry) error {
		return st.WithWorkspace(ctx, e.Workspace, func(q *store.Queries) error { return alog.Append(ctx, q, e) })
	}
	cli, err := downloads.Open(f.cliDownloads)
	if err != nil {
		return err
	}
	if n := len(cli.List()); n > 0 {
		log.Info("serving CLI downloads", "builds", n, "dir", f.cliDownloads)
	}
	identities := routing.StoreIdentities(st.WithWorkspace)
	accounts := routing.NewAccounts(cat, identities) // REST and /mcp choose accounts alike
	bodies, err := f.limits.bodies(log)
	if err != nil {
		return err
	}
	compose, err := envBool("KELSO_COMPOSE")
	if err != nil {
		return err
	}
	srv, err := httpapi.New(httpapi.Config{CLIDownloads: cli, Compose: compose, PrivateCA: g.privateCA, CLI: pagesCLI(os.Getenv("KELSO_CLI"), cfg.Origin), Idempotency: g.idem, Workspace: cfg.Workspace, PublicOrigin: cfg.Origin, Authenticator: an, Tokens: tok, Access: access, Used: tok.Used,
		Managing: tok, ManagingApps: managing, ManagedWorkspaces: g.managed, Connect: g.connect, ConnectSessionOf: adm.ConnectSessionOf, BackupDays: f.backupDays,
		Upstream: up, UpstreamSignIn: an,
		Confirmations: conf, UpstreamConfirm: conf.Complete,
		ConfirmSettings:  conf,
		Subscriptions:    g.events,
		Watches:          g.watches,
		Team:             teams,
		Invites:          an,                // joining by invite with a passkey
		UpstreamInvite:   an.UpstreamInvite, // joining by invite through the provider
		PersonalPolicies: pstore,
		AuditMembers:     members,
		Consents:         consents.New(st.WithWorkspace),
		TwoPerson:        tp,
		AccessLimits:     limiter,

		Ready:          system.StoreReadiness(cfg.Workspace, st, kr, an.OutboxHealth, alog.LossHealth(cfg.Workspace), g.jobs.Health, log).Check, // /readyz
		AdvisoryChecks: map[string]bool{system.CheckOutbox: true, system.CheckLosses: true, system.CheckJobs: true},                             // shown, the gateway stays ready
		// The Kelso-Workspace header may name the workspace by its slug.
		WorkspaceSlugs: func(ctx context.Context, wsp core.WorkspaceID) (slug string, err error) {
			err = st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				w, err := q.GetWorkspace(ctx, string(wsp))
				slug = w.Slug
				return err
			})
			return slug, err
		},
		PinnedBy: func(cred []byte) []string {
			var out []string
			for _, b := range hub.PinnedBy(cfg.Workspace, cred) {
				out = append(out, string(b))
			}
			return out
		},
		Passkeys: an, HandOffs: an, AS: tok, TokenAdmin: tok, Devices: tok, WorkspaceAgents: tok, Connections: conns.List, Bundles: tok, Policy: tg.Policy(engine), PolicyStore: pstore, Permissions: pstore, LocaliseStepUpDetails: policy.LocaliseLoosening, Names: pstore, Approvals: apr, ClientApprovals: apr, Audit: alog,
		Catalog: cat, Describer: tg.Runtime(rt), Pipeline: pl, Results: results, Discovery: disc, Admin: adm, ConnectionReads: adm.ReadConnections,
		RP: webauthn.RelyingParty{ID: u.Hostname(), Origin: cfg.Origin, Name: "Kelso"}, TrustedProxies: proxies,
		Clock: clock, Log: log, Refusals: refusals, Bodies: bodies,
		Apps: appReg, ReturnTo: appReg, Files: fetcher, Stages: g.files.Stager,
		ChangeSets: sets, ChangeSetPolicy: pstore, ChangeSetAgentName: agentName(st),
		PrincipalNames: func(ctx context.Context, wsp core.WorkspaceID, ids []string) (map[string]string, error) {
			names := make(map[string]string, len(ids))
			err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				rows, err := q.NotifyNames(ctx, string(wsp), ids)
				for _, r := range rows {
					names[r.ID] = r.Name
				}
				return err
			})
			return names, err
		},
		Notifications: g.notify, // ADR-0054
		Content:       g.content,
		Browsers:      g.browsers,
		Profiles:      g.browsers,
		Accounts:      accounts,
		Recovery:      recoveryKeys{st: sd, db: st, alog: alog, ws: cfg.Workspace}}) // ADR-0045
	if err != nil {
		return err
	}
	// An approval decided at the upstream callback or a floor passkey half runs as one decided through the API.
	conf.WireExecutor(func(ctx context.Context, ids []core.ApprovalID) { srv.ExecuteApproved(ctx, cfg.Workspace, ids) })
	// The MCP endpoint (13 MCP surface). Its public origin is the token service's issuer: the DPoP htu, the /mcp
	// audience and the resource_metadata URL in its challenges all derive from the same origin, or every token would
	// be refused and clients pointed at the wrong metadata.
	g.mcp, err = mcpserver.New(mcpserver.Config{Workspace: cfg.Workspace, PublicOrigin: cfg.Origin, Tokens: tok, Used: tok.Used, OwnAccess: tok.OwnAccess, Nonces: tok,
		Catalog: cat, Pipeline: pl, Approvals: apr, Results: results, Sessions: tok, TrustedProxies: proxies,
		Accounts: accounts, Identities: identities,
		Refusals: refusals, Version: version, Clock: clock, Log: log, Files: fetcher, Bodies: bodies,
		ContentRelease: g.content.Request,
		VendorMCP:      vendorMCP(reg),
		Access:         g.events,
		MaxResponse:    g.hub.MaxResponse()}) // named to clients, so the CLI's shim reads by it
	if err != nil {
		return err
	}
	mux := routes.New()
	linkPath, link := g.browsers.Handler()                  // where brokers connect, browser hosts do
	mux.Handle(downloads.Prefix, openapi.WorkspaceAny, cli) // public release binaries
	if g.tunnelOrigin == "" {
		hub.Mount(mux)
		hub.MountLink(mux, linkPath, link)
	} else {
		// The tunnel has its own listener and origin: brokers verify discovery and the TLS binding for the origin they
		// dial, over the same end-to-end TLS, so that listener serves both.
		tid, err := system.LoadIdentity(ctx, kr, sd.chain(), g.tunnelOrigin, clock)
		if err != nil {
			return err
		}
		tdisc, err := system.NewDiscovery(system.DiscoveryConfig{Identity: tid, Log: alog, Tx: st.WithWorkspace,
			Issuer: cfg.Origin, Version: version})
		if err != nil {
			return err
		}
		g.tunnelIdentity = tid
		tmux := routes.New()
		hub.Mount(tmux)
		hub.MountLink(tmux, linkPath, link)
		tmux.Handle("GET /.well-known/kelso", openapi.WorkspaceHome, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d, err := tdisc.Discovery(r.Context(), cfg.Workspace)
			if err != nil {
				log.Error("tunnel discovery", "err", err.Error())
				http.Error(w, "discovery unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(d)
		}))
		if g.tunnelHandler, err = tmux.Handler(); err != nil {
			return err
		}
	}
	mux.Handle("GET "+browsers.AgentPath, openapi.WorkspaceHome, g.browsers.AgentHandler())
	mux.Handle(browsers.ViewerPagePath, openapi.WorkspaceHome, g.browsers.ViewerPageHandler())
	mux.Handle(browsers.ViewerSocketPath, openapi.WorkspaceHome, g.browsers.ViewerHandler())
	// Not the whole of /connect/: a pattern for it would redirect the web admin's page /connect.
	connect := srv.ConnectPage()
	mux.Handle(httpapi.ConnectPagePath, openapi.WorkspaceCredential, connect)
	mux.Handle(httpapi.ConnectLinkPath, openapi.WorkspaceCredential, connect)
	mux.Handle(mcpserver.Path, openapi.WorkspaceHome, srv.WithView(g.mcp.Handler()))
	admin, err := webadmin.Handler()
	if err != nil {
		return err
	}
	// The web admin's static files, and the API, whose routes have a class each (httpapi.New).
	mux.Handle("/", openapi.WorkspaceAny, withAdmin(srv.Handler(), admin))
	if g.handler, err = mux.Handler(); err != nil {
		return err
	}
	g.bodies, g.proxies = bodies, proxies
	return nil
}

// apiServer serves the API, the web admin and, without a listener of its own, the tunnel.
func (g *gateway) apiServer(l requestLimits) *http.Server {
	h := g.bodies.Handler(withHSTS(g.cfg.Origin, g.handler), g.proxies...)
	if g.browsers != nil {
		h = g.browsers.ProtectViewer(h)
	}
	srv := g.server(httpapi.ProtectConnectPage(h), l)
	if g.tunnelHandler == nil {
		browsers.Windows(srv)
	}
	return srv
}

// tunnelServer serves the tunnel's own listener. Its connections come straight from brokers, or with a PROXY header, so
// an X-Forwarded-For there names nobody.
func (g *gateway) tunnelServer(l requestLimits) *http.Server {
	srv := g.server(g.bodies.Handler(g.tunnelHandler), l)
	browsers.Windows(srv)
	return srv
}

// server is an http.Server for h, which the request body guard wraps whole: every request a server takes is under the
// request limits, also one its mux or net/http answers itself. A client that doesn't take its response loses it.
func (g *gateway) server(h http.Handler, l requestLimits) *http.Server {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		// The deadline of a body net/http reads without calling h: it answers an Expect header it doesn't know itself.
		// The guard takes over for every request that reaches h.
		ReadTimeout:    g.bodies.Timeout(),
		MaxHeaderBytes: int(l.headerKiB << 10), //nolint:gosec // G115: at most 1 MiB
		// net/http's own answer to "OPTIONS *" reads the body outside h, so without the guard's deadline.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(g.log.Handler(), slog.LevelWarn)}
	stall.Limit(srv, stall.DefaultAfter)
	return srv
}

// serve runs the listener and the background work until ctx ends.
func (g *gateway) serve(ctx context.Context, f serveFlags) error {
	hs := g.apiServer(f.limits)
	var ts *http.Server
	if g.tunnelHandler != nil {
		// Proxied mode: the web and API in plain HTTP on loopback behind the proxy, the tunnel on its own TLS
		// listener that the proxy passes through (TCP), so brokers see the gateway's own certificate.
		tc, err := g.tlsConfig(ctx, f)
		if err != nil {
			return err
		}
		ts = g.tunnelServer(f.limits)
		ts.TLSConfig = tc
		if host, _, err := net.SplitHostPort(f.listen); err != nil || !isLoopback(host) {
			return errors.New("with --tunnel-listen, --listen serves plain HTTP and must be a loopback address")
		}
	} else if f.cert != "" || f.key != "" {
		tc, err := g.tlsConfig(ctx, f)
		if err != nil {
			return err
		}
		hs.TLSConfig = tc
	} else if host, _, err := net.SplitHostPort(f.listen); err != nil || !isLoopback(host) {
		return errors.New("without --tls-cert the gateway listens on loopback only (behind a TLS-terminating proxy)")
	}
	if err := g.refreshBinding(ctx); err != nil {
		return err
	}
	// The gateway's own workspace, made before there was a directory or by an init that doesn't write it.
	if err := g.idn.AddWorkspace(ctx, g.cfg.Workspace); err != nil {
		return fmt.Errorf("list the workspace: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", f.listen)
	if err != nil {
		return err
	}
	// Behind a TCP passthrough proxy every connection comes from the proxy: its PROXY header names the client, for
	// the device sign-in page, ip_allow and the per-address limits (docs/design/03, Client addresses).
	ln = proxyproto.Wrap(ln, f.proxyProtocolFrom)
	var tln net.Listener
	if ts != nil {
		if tln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", f.tunnelListen); err != nil {
			_ = ln.Close()
			return err
		}
		tln = proxyproto.Wrap(tln, f.proxyProtocolFrom)
	}
	bg, cancel := context.WithCancel(ctx)
	// Held until everything else has stopped: requests that still run may execute approvals.
	held, giveUp := context.WithCancel(context.WithoutCancel(ctx))
	var lease sync.WaitGroup
	lease.Go(func() {
		g.lease.Keep(held, func(err error) { g.log.Warn("the gateway's lease can't be renewed", "err", err.Error()) })
	})
	defer lease.Wait()
	defer giveUp()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); g.jobs.Run(bg) }() // for every workspace
	go func() { defer wg.Done(); g.loop(bg, f) }()  // for the process
	wg.Add(1)
	go func() { defer wg.Done(); _ = g.events.Run(bg) }() // wakes long-polls and streams (LISTEN kelso_events)
	// ADR-0027 §8: a person deprovisioned through another process is rechecked here too (LISTEN upstream_ended).
	wg.Add(1)
	go func() { defer wg.Done(); _ = g.st.Listen(bg, upstream.EndedChannel, g.upstream.Ended) }()
	// A browser host that was paused or withdrawn through another process is cut here too (LISTEN browser_host_cut).
	wg.Add(1)
	go func() { defer wg.Done(); _ = g.st.Listen(bg, browsers.CutChannel, g.browsers.Heard) }()
	// The identity side's audit entries that weren't delivered when written: now, then every authn.DefaultOutboxRetry.
	wg.Add(1)
	go func() { defer wg.Done(); g.authn.RunOutbox(bg) }()
	wg.Go(func() { g.mcpUsage.Run(bg) })
	wg.Add(1)
	go func() {
		defer wg.Done()
		g.files.Run(bg, func(err error) { g.log.Warn("files", "err", err.Error()) })
	}()
	errc := make(chan error, 3)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := g.watchHistory(bg, historyEvery); err != nil {
			errc <- err
		}
	}()
	go func() {
		if hs.TLSConfig != nil {
			errc <- hs.ServeTLS(ln, "", "")
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	if ts != nil {
		go func() { errc <- ts.ServeTLS(tln, "", "") }()
		g.log.Info("serving the broker tunnel", "listen", f.tunnelListen, "origin", g.tunnelOrigin)
	}
	g.log.Info("serving", "listen", f.listen, "origin", g.cfg.Origin)
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer scancel()
	g.browsers.StopAgents(sctx)
	_ = hs.Shutdown(sctx)
	if ts != nil {
		_ = ts.Shutdown(sctx)
	}
	wg.Wait()
	g.connect.Wait()
	// Only now nothing can Kick a background sync any more (a request or a loop still running could): stop them.
	g.sources.Close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// historyEvery is how soon a gateway that runs on a restored database stops serving.
const historyEvery = 15 * time.Second

// watchHistory returns when the database has another history than at the start: a backup was restored under the running
// gateway, and what it holds in memory is of another past.
func (g *gateway) watchHistory(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := g.live.SameHistory(ctx); errors.Is(err, managed.ErrHistory) {
			return err
		}
	}
}

// pagesCLI is the CLI's path for the web pages' commands: only where the gateway's address leads to this host alone, since
// any other computer has a CLI of its own and needn't learn a path of this one, and only a path that is one word in
// every shell.
func pagesCLI(path, origin string) string {
	u, err := url.Parse(origin)
	if err != nil || !isLoopback(u.Hostname()) && !strings.HasSuffix(u.Hostname(), ".localhost") || !plainPath.MatchString(path) {
		return ""
	}
	return path
}

var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// loop runs the periodic work of the process, which belongs to no workspace: expired credential locators, certificate
// reloads and the TLS binding.
func (g *gateway) loop(ctx context.Context, f serveFlags) {
	t := time.NewTicker(bindingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// A day is spare for a gateway whose clock dated an expiry: nothing finds a credential by its expired locator.
			if _, err := g.idn.SweepLocators(ctx, 24*time.Hour); err != nil {
				g.log.Error("credential locator sweep", "err", err.Error())
			}
			if f.cert != "" {
				if err := g.loadCert(f); err != nil {
					g.log.Error("reload certificate", "err", err.Error())
				}
			}
			if err := g.refreshBinding(ctx); err != nil {
				g.log.Error("tls binding", "err", err.Error())
			}
		}
	}
}

// reconcileMembers brings the identity side of the workspace's memberships in line with the workspace side
// (team.Service.Reconcile): an index row a failed accept didn't write, or one a failed leave didn't end, with its
// session grants.
func (g *gateway) reconcileMembers(ctx context.Context, wsp core.WorkspaceID) error {
	n, err := g.team.Reconcile(ctx, wsp)
	if n > 0 {
		g.log.Warn("membership index repaired", "workspace", string(wsp), "rows", n)
	}
	return err
}

// rotateDueSigningKeys rotates the signing keys whose schedule (keys.RotateEvery: token keys 90 days, grant keys 30,
// log keys a year) has come, with the default overlap (ADR-0047), and audits each rotation. A log key is staged and
// activated by the next checkpoint; while it waits the purpose stays due and is left alone.
//
// The grant key changes together with its keyset. The job also stores the one for a retired key whose overlap has ended. Only the key before can introduce the new one to the brokers,
// and only until its overlap ends, whether a broker is there to ask or not.
func (g *gateway) rotateDueSigningKeys(ctx context.Context, wsp core.WorkspaceID) error {
	due, err := g.keys.Due(ctx, wsp)
	if err != nil {
		return fmt.Errorf("key rotation schedule: %w", err)
	}
	var errs []error
	for _, p := range due {
		if !slices.Contains(keys.SigningPurposes, p) {
			continue // data keys rotate on demand with their re-wrap job (keys rotate-workspace), not here
		}
		if staged, err := g.keys.Staged(ctx, wsp, p); err != nil || staged {
			continue // a key already waits for its checkpoint (log-sign): nothing to do until it is active
		}
		var r keys.SigningRotation
		rotate := func(ctx context.Context) (err error) {
			if r, err = g.keys.RotateSigning(ctx, wsp, p, keys.RotateSigningOptions{IfDue: true}); err != nil {
				return err
			}
			f := map[string]any{"purpose": string(p), "kid": r.New.ID, "version": r.New.Version, "active": r.Activated,
				"revoke_previous": false, "backend": r.New.Ref.Backend, "via": "schedule"}
			if r.RetireAfter != nil {
				f["previous_until"] = r.RetireAfter.UTC().Format(time.RFC3339)
			}
			return g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				return g.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: "key.rotated",
					Time: g.clock.Now(), Fields: f})
			})
		}
		if p == keywrap.PurposeGrantSign {
			err = tunnelhub.GrantKeyChange{Tx: g.st.WithWorkspace, Grant: g.keys, Now: g.clock.Now}.Do(ctx, wsp, rotate)
		} else {
			err = g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return rotate(store.Join(ctx, q)) })
		}
		if errors.Is(err, keys.ErrNotDue) {
			continue // another gateway instance rotated it first
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rotate the %s key: %w", p, err))
			continue
		}
		g.log.Info("scheduled key rotation", "workspace", string(wsp), "purpose", string(p), "kid", r.New.ID, "version", r.New.Version, "active", r.Activated)
	}
	if g.hub != nil {
		if _, err := g.hub.Keyset(ctx, wsp); err != nil {
			errs = append(errs, fmt.Errorf("store the grant keyset: %w", err))
		}
	}
	return errors.Join(errs...)
}

// refreshBinding signs the binding for the gateway's own TLS key and the keys `tls bind` recorded.
func (g *gateway) refreshBinding(ctx context.Context) error {
	recorded, err := g.bound.Load()
	if err != nil {
		return err
	}
	g.certMu.RLock()
	own := append([][]byte(nil), g.ownSPKI...)
	g.certMu.RUnlock()
	if g.tunnelIdentity != nil {
		// The tunnel origin is reached by TCP passthrough: only the gateway's own certificate is presented there.
		if len(own) > 0 {
			if err := g.tunnelIdentity.Bind(ctx, own); err != nil {
				return err
			}
		}
		// The API origin is behind the proxy: the keys `tls bind` recorded.
		if len(recorded) == 0 {
			return nil
		}
		return g.identity.Bind(ctx, recorded)
	}
	return g.identity.Bind(ctx, append(own, recorded...))
}

func (g *gateway) loadCert(f serveFlags) error {
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return err
	}
	g.certMu.Lock()
	g.cert, g.ownSPKI, g.certPrivate = &c, [][]byte{system.SPKIHash(leaf)}, !vouched(c.Certificate, nil)
	g.certMu.Unlock()
	return nil
}

// vouched reports whether an authority in roots (nil: the system's) vouches for the leaf of chain. Only who signed it
// counts: an expired certificate of a public authority is no reason to stop checking authorities.
func vouched(chain [][]byte, roots *x509.CertPool) bool {
	between := x509.NewCertPool()
	var leaf *x509.Certificate
	var first, last time.Time
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return false
		}
		if i == 0 {
			leaf, first, last = c, c.NotBefore, c.NotAfter
		} else {
			between.AddCert(c)
			if c.NotBefore.After(first) {
				first = c.NotBefore
			}
			if c.NotAfter.Before(last) {
				last = c.NotAfter
			}
		}
	}
	if leaf == nil {
		return false
	}
	now := time.Now()
	opts := x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: now}
	_, err := leaf.Verify(opts)
	if err == nil {
		return true
	}
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !now.After(invalid.Cert.NotAfter) || first.After(last) {
		return false
	}
	// Issuers may expire before the leaf. Classify an expired chain only where their validity overlaps.
	opts.CurrentTime = first.Add(last.Sub(first) / 2)
	_, err = leaf.Verify(opts)
	return err == nil
}

// privateCA reports whether the web origin's certificate is the gateway's own and no public authority's. With a tunnel
// listener of its own, or behind a proxy whose keys `tls bind` recorded, people see the proxy's certificate instead.
func (g *gateway) privateCA() bool {
	if g.tunnelHandler != nil {
		return false
	}
	if recorded, err := g.bound.Load(); err != nil || len(recorded) > 0 {
		return false
	}
	g.certMu.RLock()
	defer g.certMu.RUnlock()
	return g.certPrivate
}

// tlsConfig serves h2 (brokers require it) with the gateway certificate, reloaded from its files, and asks for a client
// certificate (the tunnel's mTLS). The hub verifies it in the handshake, against the one CA it names: with a pool of
// every workspace's CA, crypto/tls would accept a certificate without saying whose it is, and send the names of the CAs,
// which hold workspace ids, to whoever connects. ClientCAs is that list of names only, and has the gateway's own
// workspace's CA, so that a browser with other certificates doesn't ask its user to choose one. A broker sends its
// certificate whatever the list says.
func (g *gateway) tlsConfig(ctx context.Context, f serveFlags) (*tls.Config, error) {
	if err := g.loadCert(f); err != nil {
		return nil, err
	}
	if err := g.hub.Prepare(ctx, g.cfg.Workspace); err != nil {
		return nil, err
	}
	ca, err := g.hub.CA(ctx, g.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	tc := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		ClientCAs:  pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			g.certMu.RLock()
			defer g.certMu.RUnlock()
			return g.cert, nil
		},
	}
	g.hub.VerifyClients(tc)
	return tc, nil
}

// intakeRef breaks the cycle between the tunnel hub (which hands broker batches to the intake) and the intake (which
// screens through the pipeline, which runs ops through the hub). Before it is set, batches are refused unacked, so
// the broker re-sends them.
type intakeRef struct{ in *events.Intake }

func (r *intakeRef) Batch(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch) (*brokerv1.WatchAck, error) {
	if r.in == nil {
		return nil, errors.New("the watch intake is not ready")
	}
	return r.in.Batch(ctx, wsp, brk, b)
}

func (r *intakeRef) Summary(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, s *brokerv1.PollSummary) error {
	if r.in == nil {
		return errors.New("the watch intake is not ready")
	}
	return r.in.Summary(ctx, wsp, brk, s)
}

func (r *intakeRef) SourceStatus(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, st *brokerv1.SourceStatus) error {
	if r.in == nil {
		return errors.New("the watch intake is not ready")
	}
	return r.in.SourceStatus(ctx, wsp, brk, st)
}

func (r *intakeRef) BudgetShare(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.BudgetShare) error {
	if r.in == nil {
		return errors.New("the watch intake is not ready")
	}
	return r.in.BudgetShare(ctx, wsp, brk, b)
}

// Rejected implements tunnelhub.BatchRejecter: the hub's own rejections are audited too.
func (r *intakeRef) Rejected(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch, reason string) (*brokerv1.WatchAck, error) {
	if r.in == nil {
		return nil, errors.New("the watch intake is not ready")
	}
	return r.in.Rejected(ctx, wsp, brk, b, reason)
}

var _ tunnelhub.BatchRejecter = (*intakeRef)(nil)

// appRegistryRef and watchServiceRef break the cycles around the app registry (see wire): it is built after the
// taint tracker and the queue that ask it about apps, and before the watches it pauses. Both are set in wire,
// before anything is served.
type appRegistryRef struct{ core.AppRegistry }

type watchServiceRef struct{ core.WatchService }

// confirmerRef breaks the cycle between the upstream relying party and the workspace's Confirmer, which is built from
// the relying party. Until it is set every call fails, so nothing reads a missing method as passkey.
type confirmerRef struct{ c core.Confirmer }

var errConfirmerNotReady = errors.New("confirmations are not ready")

func (r *confirmerRef) Create(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, ref string, bound []byte, exp time.Time) (core.ConfirmChallenge, error) {
	if r.c == nil {
		return core.ConfirmChallenge{}, errConfirmerNotReady
	}
	return r.c.Create(ctx, p, purpose, ref, bound, exp)
}

func (r *confirmerRef) Prepare(ctx context.Context, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose) context.Context {
	if r.c == nil {
		return ctx // Spend refuses
	}
	return r.c.Prepare(ctx, p, id, purpose)
}

func (r *confirmerRef) Spend(ctx context.Context, q *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose, bound []byte) ([]core.ConfirmEvidence, error) {
	if r.c == nil {
		return nil, errConfirmerNotReady
	}
	return r.c.Spend(ctx, q, p, id, purpose, bound)
}

func (r *confirmerRef) Method(ctx context.Context, wsp core.WorkspaceID) (core.ConfirmMethod, error) {
	if r.c == nil {
		return "", errConfirmerNotReady
	}
	return r.c.Method(ctx, wsp)
}

func (r *confirmerRef) MethodFor(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (core.ConfirmMethod, error) {
	if r.c == nil {
		return "", errConfirmerNotReady
	}
	return r.c.MethodFor(ctx, wsp, user)
}

func (r *confirmerRef) Accepts(ctx context.Context, wsp core.WorkspaceID, user core.UserID, m core.ConfirmMethod) error {
	if r.c == nil {
		return errConfirmerNotReady
	}
	return r.c.Accepts(ctx, wsp, user, m)
}

func (r *confirmerRef) Required(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, ref string) ([]evidence.Kind, error) {
	if r.c == nil {
		return nil, errConfirmerNotReady
	}
	return r.c.Required(ctx, p, purpose, ref)
}

func (r *confirmerRef) Eligible(ctx context.Context, wsp core.WorkspaceID, user core.UserID, purpose core.ConfirmPurpose, ref string) (bool, core.PendingReason, error) {
	if r.c == nil {
		return false, "", errConfirmerNotReady
	}
	return r.c.Eligible(ctx, wsp, user, purpose, ref)
}

// stepUpRef breaks the cycle between tokens (which verifies step-up for device decisions) and authn (which needs
// the token service).
type stepUpRef struct{ s *authn.Service }

func (r *stepUpRef) VerifyStepUp(ctx context.Context, p core.Principal, h [32]byte, a core.StepUpAssertion) error {
	if r.s == nil {
		return errors.New("step-up is not ready")
	}
	return r.s.VerifyStepUp(ctx, p, h, a)
}

// callersNow says how the caller of work that outlives its request stands now: a web session, or the access of a token.
type callersNow struct {
	an interface {
		Current(ctx context.Context, p core.Principal) (core.Principal, error)
	}
	tok *tokens.Service
}

// stands is pipeline.Config.Stands.
func (c callersNow) stands(ctx context.Context, d core.Descriptor) (core.Principal, error) {
	switch p := d.Principal; {
	case p.WebSession != "":
		return c.an.Current(ctx, p)
	case p.Family != "":
		d.Session.ID = "" // a renewal may start the next session while the call runs; one that is over stops it
		return c.tok.CheckLineage(ctx, p.Workspace, p.Family, d)
	default: // kelso's own work
		return p, nil
	}
}

func (c callersNow) lives(ctx context.Context, p core.Principal) (err error) {
	switch {
	case p.WebSession != "":
		_, err = c.an.Current(ctx, p)
	case p.Family != "":
		err = c.tok.Lives(ctx, p)
	}
	return err
}

// grantSigner signs grants with the workspace's active grant key; the key id is the one the keyset publishes. Every order for a
// broker gets its signer here, so this is the one place that asks before each of them whether it may still go out (05 The
// live check): the call that runs judges itself (core.WithJudge); for a read without one, before a call is judged or for a
// file link, the access must live. What kelso does by itself with a kept item has no access.
type grantSigner struct {
	km    *keys.Manager
	home  core.WorkspaceID
	may   func(ctx context.Context, by core.Principal) error // tokens.Service.MaySign; no app runs the home workspace
	lives func(ctx context.Context, by core.Principal) error
	wait  time.Duration // how long asking may take; 0: signWait
}

// signWait is how long the signer may ask. An approved call has no client that could end it.
const signWait = 5 * time.Second

func (s grantSigner) GrantSigner(ctx context.Context, wsp core.WorkspaceID, by core.Principal) (grant.Signer, error) {
	if by.Workspace != wsp {
		return nil, errors.New("a grant for another workspace than its principal's")
	}
	may := func(ctx context.Context) error {
		if core.IsDestroying(ctx) {
			return nil
		}
		if wsp != s.home {
			if err := s.may(ctx, by); err != nil {
				return err
			}
		}
		if j := core.JudgeFrom(ctx); j != nil {
			return j.May(ctx)
		}
		if s.lives == nil || core.IsRenewal(ctx) || core.IsEnding(ctx) {
			return nil
		}
		return s.lives(ctx, by)
	}
	k, err := s.km.Signer(ctx, wsp, keywrap.PurposeGrantSign)
	if err != nil {
		return nil, err
	}
	return versionSigner{km: s.km, wsp: wsp, k: k, may: may, wait: cmp.Or(s.wait, signWait)}, nil
}

type versionSigner struct {
	km   *keys.Manager
	wsp  core.WorkspaceID
	k    keys.Key
	may  func(context.Context) error
	wait time.Duration
}

func (s versionSigner) KeyID() string { return s.k.ID }
func (s versionSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	asking, done := context.WithTimeout(ctx, s.wait)
	defer done()
	if err := s.may(asking); err != nil {
		if asking.Err() != nil { // whatever it says then: a policy that can't be read denies
			return nil, kelso.Wrap(problem.Transient, err, "kelso couldn't check in time whether the call is still allowed, so the request wasn't sent")
		}
		return nil, err
	}
	sig, _, err := s.km.SignWith(ctx, s.wsp, keywrap.PurposeGrantSign, s.k.Version, m)
	return sig, err
}

// cursorKeys derives the cursor sealing keys from the workspace MAC key (11 Key hierarchy), one per MAC key version.
// A cursor sealed before a MAC key rotation opens while the previous version is inside its overlap (ADR-0053); after
// it, or after --revoke-previous, it fails with cursor_invalid and the caller starts the listing again.
// The keys of sealed values are derived the same way under their own label.
type cursorKeys struct {
	km    *keys.Manager
	label string
}

const (
	cursorKeyLabel     = "kelso-cursor-key-v1"
	contentTagKeyLabel = "kelso-content-tag-key-v1"
	valueKeyLabel      = "kelso-sealed-value-key-v1"
)

func (c cursorKeys) CursorKey(ctx context.Context, wsp core.WorkspaceID) ([]byte, uint32, error) {
	k, key, err := c.km.MAC(ctx, ids.WorkspaceID(wsp), c.label, nil)
	return k, key.Version, err
}

func (c cursorKeys) CursorKeyVersion(ctx context.Context, wsp core.WorkspaceID, version uint32) ([]byte, error) {
	k, _, err := c.km.MACWith(ctx, ids.WorkspaceID(wsp), version, c.label, nil)
	if errors.Is(err, keys.ErrKeyUnusable) {
		return nil, fmt.Errorf("%w: %w", opruntime.ErrKeyVersion, err)
	}
	return k, err
}

// contentTagKeys derives the keys of content tags from the workspace MAC key as cursorKeys does, under their own label.
// A tag that no longer checks is a conflict, and the caller reads the content again.
type contentTagKeys struct{ km *keys.Manager }

func (c contentTagKeys) ContentTagKey(ctx context.Context, wsp core.WorkspaceID) ([]byte, error) {
	k, _, err := c.km.MAC(ctx, ids.WorkspaceID(wsp), contentTagKeyLabel, nil)
	return k, err
}

func (c contentTagKeys) ContentTagKeys(ctx context.Context, wsp core.WorkspaceID) ([][]byte, error) {
	versions, err := c.km.MACKeys(ctx, ids.WorkspaceID(wsp))
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(versions))
	for _, v := range versions {
		k, _, err := c.km.MACWith(ctx, ids.WorkspaceID(wsp), v.Version, contentTagKeyLabel, nil)
		if errors.Is(err, keys.ErrKeyUnusable) {
			continue // it ended after the versions were listed
		}
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// brokerKeys reads a broker's identity key for receipt verification.
type brokerKeys struct {
	tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
}

func (b brokerKeys) IdentityPub(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	err := b.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.BrokerGet(ctx, string(wsp), string(brk))
		if err != nil {
			return err
		}
		if len(rows) != 1 || len(rows[0].IdentityPub) != ed25519.PublicKeySize {
			return errors.New("unknown broker")
		}
		pub = ed25519.PublicKey(rows[0].IdentityPub)
		return nil
	})
	return pub, err
}

// withAdmin serves the web admin (webadmin, with its security headers) next to the API on the one origin: a GET or
// HEAD outside the API's paths is an admin page or asset; everything else is the API's, which answers unknown routes
// with a problem. Routes mounted on their own (the tunnel, /mcp) are more specific patterns and never reach here.
func withAdmin(api, admin http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !apiPath(r.URL.Path) {
			admin.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	})
}

// apiPath reports the paths the API owns: /v1, discovery, the authorization server, the connection callback and
// the probes (/healthz, /readyz: a GET of them must reach the API's checks, not an admin page).
func apiPath(p string) bool {
	if p == "/v1" || p == "/mcp" || p == "/healthz" || p == "/readyz" {
		return true
	}
	if p == "/auth/upstream/callback" { // The upstream sign-in callback (ADR-0027 §2.4)
		return true
	}
	if p == "/healthz" || p == "/readyz" { // the probes, which would otherwise go to the web admin
		return true
	}
	for _, prefix := range []string{"/v1/", "/.well-known/", "/oauth2/", "/oauth/", "/mcp/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// laterOp is an internal op whose implementation exists only after the pipeline (the workspace settings' held
// limits change): until it is set, running it fails closed.
type laterOp struct{ op core.InternalOp }

func (l *laterOp) Execute(ctx context.Context, q *store.Queries, a core.Approval) ([]byte, error) {
	if l.op == nil {
		return nil, kelso.New(problem.Internal, "the op is not wired yet")
	}
	return l.op.Execute(ctx, q, a)
}

// laterPreviews is the approvals' preview source, set once the content release exists (it holds its approvals).
type laterPreviews struct{ src approvals.PreviewSource }

func (l *laterPreviews) ViewPreview(ctx context.Context, viewer core.Principal, a core.Approval) (kit.Preview, bool) {
	if l.src == nil {
		return kit.Preview{}, false
	}
	return l.src.ViewPreview(ctx, viewer, a)
}

// catalogChanged has open streams read their catalog again. The MCP server is set after the services that call this, before anything is
// served.
func (g *gateway) catalogChanged() {
	if g.mcp != nil {
		g.mcp.CatalogChanged()
	}
}

// upstreamStepUpDetails puts the upstream relying party's warnings (a removed link revokes its user's token
// families) before next's details.
func upstreamStepUpDetails(up *upstream.Service, next func(context.Context, core.Principal, core.StepUpRequest) ([]string, error)) func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
	return func(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
		lines, err := up.StepUpDetails(ctx, p, req)
		if err != nil {
			return nil, err
		}
		more, err := next(ctx, p, req)
		if err != nil {
			return nil, err
		}
		return append(lines, more...), nil
	}
}

// floorRoutes are the step-ups that are floor actions under floor_passkey: a policy activation or permission settings
// change when it loosens anything, as its step-up screen lists it.
func floorRoutes(ps *policy.Store) confirm.FloorRoutes {
	return confirm.FloorRoutes{
		Activation: func(ctx context.Context, wsp core.WorkspaceID, version, ifMatch string) (bool, error) {
			lines, err := ps.ActivationStepUpDetails(ctx, wsp, version, ifMatch)
			return len(lines) > 0, err
		},
		Permissions: func(ctx context.Context, wsp core.WorkspaceID, body json.RawMessage, ifMatch string) (bool, error) {
			lines, err := ps.PermissionsStepUpDetails(ctx, wsp, body, ifMatch)
			return len(lines) > 0, err
		},
	}
}

// agentLogins says what an agent's login gives (tokens.Service).
type agentLogins interface {
	AgentLoginStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentLoginRequest) ([]string, error)
	AgentResetStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID) ([]string, error)
	BundleStepUpDetails(ctx context.Context, p core.Principal, bundle string, w core.BundleWrite) ([]string, error)
	AgentLimitsStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, version string, want core.LimitsOfAgent) ([]string, error)
	AgentOfferStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferRequest) ([]string, error)
	AgentAcceptStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferAnswer) ([]string, error)
	WorkspaceAgentStepUpDetails(ctx context.Context, p core.Principal, act core.WorkspaceAgentAct, agent core.AgentID, req core.WorkspaceAgentRequest) ([]string, error)
}

// policyStepUpDetails gives the step-up screen everything a change of what agents may do loosens, in full: for the
// permission settings, for activating a policy version (05 Step-up, 30 Rules 6) and for an owner's entry of their
// personal connection; and, for a connection created, adopted or refreshed, where each credential goes and who may use
// it, the apps it joins by a grant rule, and, for an app's consent widened by one connection or rule, what the app
// gains. Only a caller who may change the policy (or refresh the connection) gets them; the route itself refuses anyone
// else. adm is read late: the admin service is made after authn.
func policyStepUpDetails(ps *policy.Store, sets *changeset.Service, reg *apps.Registry, logins agentLogins, adm func() *admin.Admin) func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
	return func(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
		ifMatch := ""
		if req.ExpectedVersion != nil {
			ifMatch = *req.ExpectedVersion
		}
		switch req.Method + " " + req.Route {
		case "PUT /v1/admin/permissions":
			if !p.HasScope(core.ScopeAdminPolicy) {
				return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
			}
			return ps.PermissionsStepUpDetails(ctx, p.Workspace, req.Body, ifMatch)
		case "POST /v1/admin/policies/{version}/activate":
			if !p.HasScope(core.ScopeAdminPolicy) {
				return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
			}
			return ps.ActivationStepUpDetails(ctx, p.Workspace, req.Params["version"], ifMatch)
		case "POST /v1/admin/change-sets/{id}/confirm":
			// The touch over a change set shows the gateway's summary and each item's (30 A proposed change set).
			v, err := sets.Get(ctx, p.Workspace, req.Params["id"])
			if err != nil {
				return nil, err
			}
			return changeSetStepUpLines(ctx, p, v, func(ctx context.Context, p core.Principal, r core.StepUpRequest) ([]string, error) {
				if r.Method+" "+r.Route != "POST /v1/admin/connections" && r.Method+" "+r.Route != "POST /v1/admin/connections/{connection}/adopt" {
					return nil, nil
				}
				a := adm()
				if a == nil {
					return nil, kelso.New(problem.Internal, "the admin service isn't running yet")
				}
				return a.ConnectionStepUpDetails(ctx, p, r)
			})
		case "POST /v1/admin/browser-hosts/{host}/give-up":
			// The personal profiles of other people on the host.
			a := adm()
			if a == nil {
				return nil, kelso.New(problem.Internal, "the admin service isn't running yet")
			}
			return a.GiveUpStepUpDetails(ctx, p, req.Params["host"])
		case "PATCH /v1/admin/apps/{app}":
			// What an app's change widens, item by item (a scope added, the setting turned on).
			patch, err := httpapi.AppPatchOf(req.Body)
			if err != nil {
				return nil, err
			}
			return reg.ChangeStepUpDetails(ctx, p, core.AppID(req.Params["app"]), patch)
		case "POST /v1/device-authorizations/{user_code}/decision":
			var body struct {
				Verdict string                   `json:"verdict"`
				Scopes  []string                 `json:"scopes"`
				Pairing *core.AgentPairingChoice `json:"pairing"`
			}
			if err := json.Unmarshal(req.Body, &body); err != nil {
				return nil, kelso.New(problem.InvalidInput, "pairing decision")
			}
			if body.Pairing == nil {
				return nil, nil
			}
			pairer, ok := logins.(interface {
				AgentPairingStepUpDetails(context.Context, core.Principal, string, core.DeviceDecision) ([]string, error)
			})
			if !ok {
				return nil, kelso.New(problem.Internal, "agent pairing unavailable")
			}
			return pairer.AgentPairingStepUpDetails(ctx, p, req.Params["user_code"], core.DeviceDecision{Verdict: body.Verdict, Scopes: body.Scopes, Pairing: body.Pairing})
		case "POST /v1/agents/{agent}/login":
			lr, err := httpapi.AgentLoginRequestOf(req.Body)
			if err != nil {
				return nil, err
			}
			return logins.AgentLoginStepUpDetails(ctx, p, core.AgentID(req.Params["agent"]), lr)
		case "PUT /v1/agents/{agent}/limits":
			want, version, err := httpapi.AgentLimitsRequestOf(req.Body, ifMatch)
			if err != nil {
				return nil, err
			}
			return logins.AgentLimitsStepUpDetails(ctx, p, core.AgentID(req.Params["agent"]), version, want)
		case "POST /v1/agents/{agent}/reset":
			return logins.AgentResetStepUpDetails(ctx, p, core.AgentID(req.Params["agent"]))
		case "POST /v1/agents/{agent}/offer":
			or, err := httpapi.AgentOfferRequestOf(req.Body)
			if err != nil {
				return nil, err
			}
			return logins.AgentOfferStepUpDetails(ctx, p, core.AgentID(req.Params["agent"]), or)
		case "POST /v1/admin/agent-offers/{agent}/accept":
			oa, err := httpapi.AgentOfferAnswerOf(req.Body)
			if err != nil {
				return nil, err
			}
			return logins.AgentAcceptStepUpDetails(ctx, p, core.AgentID(req.Params["agent"]), oa)
		case "PUT /v1/me/access-bundles/{bundle}":
			// What is added to a bundle that logins follow, and whom it reaches.
			w, err := httpapi.BundleUpdateOf(req.Body)
			if err != nil {
				return nil, err
			}
			return logins.BundleStepUpDetails(ctx, p, req.Params["bundle"], w)
		case "POST /v1/admin/agents", "PUT /v1/admin/agents/{agent}/connections", "POST /v1/admin/agents/{agent}/reset":
			act, war, err := httpapi.WorkspaceAgentActOf(req.Method+" "+req.Route, req.Body)
			if err != nil {
				return nil, err
			}
			return logins.WorkspaceAgentStepUpDetails(ctx, p, act, core.AgentID(req.Params["agent"]), war)
		case "PUT /v1/connections/{connection}/policy":
			// The owner's widening of their personal connection: why it widens, as the store judges it.
			return ps.PersonalStepUpDetails(ctx, p, core.ConnectionID(req.Params["connection"]), req.Body, ifMatch)
		case "POST /v1/connections/{connection}/policy/follow":
			// What the connection may do again once it follows the workspace.
			return ps.FollowStepUpDetails(ctx, p, core.ConnectionID(req.Params["connection"]))
		case "POST /v1/admin/connections", "POST /v1/admin/connections/{connection}/adopt",
			"POST /v1/admin/connections/{connection}/refresh":
			// Where each credential goes (the fence a create derives, an adopted record's, every change of a
			// refresh's plan), and who may use the connection.
			a := adm()
			if a == nil {
				return nil, kelso.New(problem.Internal, "the admin service isn't running yet")
			}
			lines, err := a.ConnectionStepUpDetails(ctx, p, req)
			if err != nil {
				return nil, err
			}
			joins, err := a.RuleStepUpDetails(ctx, p, req)
			return append(lines, joins...), err
		case "PUT /v1/me/apps/{app}/connections/{connection}":
			return reg.ConsentStepUpDetails(ctx, p, core.AppID(req.Params["app"]), core.ConsentChange{Connection: core.ConnectionID(req.Params["connection"])})
		case "PUT /v1/me/apps/{app}/rules/{connector}":
			return reg.ConsentStepUpDetails(ctx, p, core.AppID(req.Params["app"]), core.ConsentChange{Rule: req.Params["connector"]})
		}
		return nil, nil
	}
}

// vendorMCP reports whether a connector has a vendor MCP server in some registered major (2r).
func vendorMCP(reg *catalog.Registry) func(string) bool {
	has := map[string]bool{}
	for _, c := range reg.Connectors() {
		if m, ok := reg.Manifest(c.ID, c.Major); ok && len(m.MCP) > 0 {
			has[c.ID] = true
		}
	}
	return func(service string) bool { return has[service] }
}

// changeSetStepUpLines are the lines the touch over a change set signs: the gateway's summary,
// then each item whole: its summary, its request, every value of its body, and what derive works out for it from the
// gateway's state (a new or adopted connection's fence); a policy, an activation or the permission settings by what
// its diff says it changes. The set's digest binds the items; these lines show them.
func changeSetStepUpLines(ctx context.Context, p core.Principal, v changeset.View,
	derive func(context.Context, core.Principal, core.StepUpRequest) ([]string, error)) ([]string, error) {
	lines := []string{"Proposed by " + changeSetActor(v) + ": " + v.Summary}
	for _, it := range v.Items {
		method, tmpl, _ := strings.Cut(it.Route, " ")
		lines = append(lines, "- "+it.Diff.Summary, "  "+it.Method+" "+it.Path)
		switch it.Kind {
		case changeset.KindPolicy, changeset.KindPolicyActivate, changeset.KindPermissions:
			// A whole document (a policy of up to 1 MiB, the permission settings): signed by what it changes, as the
			// gateway's diff states it, not as one line of its source. The set's digest binds the body whole. Only the
			// changed lines are shown, each with its line number (in the document before for a line removed, after for
			// one added), since the unchanged lines around it aren't.
			before, after := 0, 0
			for _, l := range it.Diff.Lines {
				switch l.Op {
				case "-":
					before++
					lines = append(lines, "  - line "+strconv.Itoa(before)+": "+l.Text)
				case "+":
					after++
					lines = append(lines, "  + line "+strconv.Itoa(after)+": "+l.Text)
				default:
					before, after = before+1, after+1
				}
			}
			for _, f := range it.Diff.Fields {
				lines = append(lines, "  "+f.Name+": "+f.Value)
			}
			for _, r := range it.Diff.Reasons {
				lines = append(lines, "  widens: "+r)
			}
			continue
		}
		sent, _, err := httpapi.SentBody(it)
		if err != nil {
			return nil, err
		}
		body, err := authn.BodyLines(method, tmpl, sent)
		if err != nil {
			return nil, err
		}
		more, err := derive(ctx, p, core.StepUpRequest{Workspace: string(p.Workspace), Method: method, Route: tmpl,
			Params: routeParams(tmpl, it.Path), Body: sent})
		if err != nil {
			return nil, err
		}
		for _, l := range append(body, more...) {
			lines = append(lines, "  "+l)
		}
	}
	return lines, nil
}

// routeParams are the path parameters a route template ("/v1/admin/connections/{connection}/adopt") names, read
// from a concrete path of it, segment by segment.
func routeParams(tmpl, path string) map[string]string {
	params := map[string]string{}
	ts, ps := strings.Split(tmpl, "/"), strings.Split(path, "/")
	if len(ts) != len(ps) {
		return params
	}
	for i, t := range ts {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			params[t[1:len(t)-1]] = ps[i]
		}
	}
	return params
}

// changeSetActor names who proposed a set: the agent's name, else its principal.
func changeSetActor(v changeset.View) string {
	if v.ProposedBy.Name != "" {
		return v.ProposedBy.Name
	}
	return v.ProposedBy.Principal
}

// agentName reads an agent's name, for a change set's review page.
func agentName(st *store.Store) func(context.Context, core.WorkspaceID, core.PrincipalID) string {
	return func(ctx context.Context, wsp core.WorkspaceID, agent core.PrincipalID) string {
		name := ""
		_ = st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			a, err := q.GetAgent(ctx, string(wsp), string(agent))
			if err == nil {
				name = a.Name
			}
			return nil
		})
		return name
	}
}

// ruleOps are the ops held under the two-person rule. The database names them too (approvals_workspace_ops).
func ruleOps() []string {
	return slices.Concat(twoperson.RuleOps(), confirm.RuleOps(), upstream.OpNames(), admin.OpNames(), tokens.LimitOpNames())
}

// mergeOps is the internal ops of several services in one map.
func mergeOps(sets ...core.InternalOps) core.InternalOps {
	out := core.InternalOps{}
	for _, ops := range sets {
		maps.Copy(out, ops)
	}
	return out
}

func (g *gateway) storeEnrolled(ctx context.Context, wsp core.WorkspaceID) error {
	due, err := g.managed.StoreEnrolled(ctx, wsp)
	if err == nil && due {
		g.jobs.Wake(managedJob, g.cfg.Workspace)
	}
	return err
}

func (g *gateway) backgroundConfig() jobs.Config {
	return jobs.Config{Home: g.cfg.Workspace, Directory: g.idn, Exists: g.st.WorkspaceExists, Log: g.log,
		Readied: func(wsp core.WorkspaceID) {
			if wsp != g.cfg.Workspace {
				g.jobs.Wake(managedJob, g.cfg.Workspace)
			}
		}}
}
