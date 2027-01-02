package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/termout"
)

// printMigrations summarizes a migration run: how many applied, their names, versions a newer gateway applied. The
// SQL itself only with verbose: it is long and the operator rarely needs it.
// maxMigrationsLine is the width a migration summary wraps at.
const maxMigrationsLine = 100

func printMigrations(w io.Writer, res store.MigrateResult, verbose bool) {
	if len(res.Applied) == 0 {
		fmt.Fprintln(w, "migrations: up to date")
	} else {
		names := make([]string, len(res.Applied))
		for i, m := range res.Applied {
			names[i] = m.Name
		}
		line := fmt.Sprintf("migrations: applied %d (%s)", len(res.Applied), strings.Join(names, ", "))
		if len(line) <= maxMigrationsLine {
			fmt.Fprintln(w, line)
		} else {
			// The names of many migrations wrap, indented, rather than one long line.
			fmt.Fprintf(w, "migrations: applied %d:\n", len(res.Applied))
			cur := ""
			for i, n := range names {
				if i < len(names)-1 {
					n += ","
				}
				if cur != "" && len(cur)+1+len(n) > maxMigrationsLine {
					fmt.Fprintln(w, cur)
					cur = ""
				}
				if cur == "" {
					cur = "  " + n
				} else {
					cur += " " + n
				}
			}
			fmt.Fprintln(w, cur)
		}
	}
	if len(res.Notes) > 0 {
		fmt.Fprintf(w, "migrations: %d logins to look at:\n", len(res.Notes))
		for _, n := range res.Notes {
			fmt.Fprintln(w, "  "+printable(n))
		}
	}
	if len(res.Unknown) > 0 {
		fmt.Fprintf(w, "migrations: %d applied by a newer gateway, left alone: %v\n", len(res.Unknown), res.Unknown)
	}
	if verbose {
		for _, m := range res.Applied {
			fmt.Fprintf(w, "-- %s\n%s\n", m.Name, strings.TrimSpace(m.SQL()))
		}
	}
}

// printable is s with what a terminal would act on, or show as something else, replaced: a note names logins as their owners
// called them.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !strconv.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// conversions are what the migrations leave to code.
func conversions() []store.Conversion {
	log := audit.AppendOnly(time.Now)
	return []store.Conversion{{After: policy.UpgradeMigration, Run: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		return policy.Upgrade(ctx, q, core.WorkspaceID(wsp), log, time.Now().UTC())
	}}}
}

// checkUpgrade is init --check.
func checkUpgrade(ctx context.Context, st state, stdout io.Writer) error {
	// A gateway in service doesn't notice that the KMS key of its keyring is gone. Once it is stopped it couldn't start again.
	if _, err := os.Stat(st.path("keyring.json")); err == nil {
		if _, err := st.keyring(ctx, false, ""); err != nil {
			return fmt.Errorf("the keyring doesn't open, so the gateway would not start again once it is stopped: %w", err)
		}
	}
	dsn, err := secretEnv("KELSO_MIGRATE_DATABASE_URL")
	if err != nil {
		return err
	}
	if dsn == "" {
		return errors.New("--check needs KELSO_MIGRATE_DATABASE_URL or KELSO_MIGRATE_DATABASE_URL_FILE (the owner's role)")
	}
	opts, err := dbOptions()
	if err != nil {
		return err
	}
	if err := store.EachWorkspace(ctx, dsn, opts, func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		return policy.CheckUpgrade(ctx, q, core.WorkspaceID(wsp))
	}); err != nil {
		return fmt.Errorf("the update would stop, and change nothing: %w", err)
	}
	_, err = fmt.Fprintln(stdout, "The policy of every workspace can be converted.")
	return err
}

// cmdInit sets a gateway up. Each step is idempotent: the identity key is created only when there is none, the
// workspace is bootstrapped only when gateway.json names none, and migrations that ran are skipped.
func cmdInit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	origin := fs.String("origin", env("KELSO_ORIGIN", ""), "the gateway's public origin, https://host[:port]")
	workspaceName := fs.String("workspace-name", "Kelso", "the workspace's display name")
	owner := fs.String("owner-handle", "owner", "the owner's handle")
	check := fs.Bool("check", false, "only check, before an update, that the policy of every workspace can be converted: read what "+
		"KELSO_MIGRATE_DATABASE_URL names, change nothing, and name everything that must be written differently first")
	verbose := fs.Bool("verbose", false, "also print the SQL of each migration applied")
	asJSON := fs.Bool("json", false, "print the result as one line of JSON (for the installer and scripts); progress goes to stderr")
	tunnelOrigin := fs.String("tunnel-origin", env("KELSO_TUNNEL_ORIGIN", ""),
		"the origin brokers dial when the tunnel has its own listener (serve --tunnel-origin): the join command names it")
	kmsKey := fs.String("kms-key", "", "make the keyring sealed from the start: "+kmsKeyUsage)
	upf := addUpstreamFlags(fs, "upstream-")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *check {
		return checkUpgrade(ctx, state{dir: *dir}, stdout)
	}
	upf.set = flagsGiven(fs)
	withUpstream := *upf.issuer != ""
	if withUpstream {
		// Checked before anything is created; the provider itself is added once the workspace exists.
		if _, err := upf.input(nil, "upstream-"); err != nil {
			return err
		}
	}
	st := state{dir: *dir}
	unlock, err := st.lockKeyring(ctx, true, stderr)
	if err != nil {
		return err
	}
	defer unlock()
	kr, err := st.keyring(ctx, true, *kmsKey)
	if err != nil {
		return err
	}
	if _, key, _ := kr.SealedBy(); *kmsKey != "" && key != *kmsKey {
		return errors.New("the gateway has a keyring already, and that KMS key doesn't seal it: run kelso-gateway keys seal --kms-key")
	}
	pub, created, err := system.InitIdentity(ctx, kr)
	if err != nil {
		return err
	}
	// The root key wraps every workspace key the database keeps (ADR-0046). Made once, like the identity key, and
	// only for a gateway not bootstrapped yet: one bootstrapped by an older release keeps its workspace keys in the
	// keyring, and a root key added now would wrap nothing.
	if cfg, ok, err := st.loadConfig(); err != nil {
		return err
	} else if ok {
		if err := checkKeyModel(ctx, kr, st.dir, cfg.Workspace); err != nil {
			return err
		}
	} else if err := ensureRoot(ctx, kr); err != nil {
		return err
	}
	if *kmsKey != "" {
		fmt.Fprintf(stderr, "the keyring is sealed by %s.\n%s\n", *kmsKey, sealProtects)
		if _, err := sayRecoveryCopy(ctx, st, kr, stderr); err != nil {
			return err
		}
	}
	res := initResult{GatewayIdentity: gatewayid.Fingerprint(gatewayid.GID(pub)), IdentityCreated: created}
	// What init did, printed once at the end: sections for people, one JSON object for scripts. Migrations are
	// progress: on stderr with --json.
	var migLog bytes.Buffer
	defer func() {
		if *asJSON {
			_, _ = stderr.Write(migLog.Bytes())
		}
	}()
	finish := func() error {
		if _, _, ok, err := readRecoveryPub(st); err == nil {
			res.RecoveryKeySet = ok
		}
		if *asJSON {
			return printJSON(stdout, res)
		}
		return res.print(termout.New(stdout), migLog.String())
	}
	mdsn, err := secretEnv("KELSO_MIGRATE_DATABASE_URL")
	if err != nil {
		return err
	}
	if dsn := mdsn; dsn != "" {
		opts, err := dbOptions()
		if err != nil {
			return err
		}
		mres, err := store.MigrateDSN(ctx, dsn, opts, migrations.FS, conversions()...)
		if err != nil {
			return fmt.Errorf("migrate: nothing was changed: %w", err)
		}
		printMigrations(&migLog, mres, *verbose)
	}
	cfg, ok, err := st.loadConfig()
	if err != nil {
		return err
	}
	if ok {
		if withUpstream {
			return errors.New("the gateway is set up already: kelso-gateway admin upstream set adds the upstream provider")
		}
		res.Workspace = string(cfg.Workspace)
		return finish()
	}
	dsn, err := secretEnv("KELSO_DATABASE_URL")
	if err != nil {
		return err
	}
	if dsn == "" || *origin == "" {
		return errors.New("bootstrapping needs KELSO_DATABASE_URL or KELSO_DATABASE_URL_FILE (the kelso_app role), " +
			"KELSO_IDENTITY_DATABASE_URL or its _FILE (the install's identity role) and --origin")
	}
	o, err := gatewayid.CanonicalOrigin(*origin)
	if err != nil {
		return err
	}
	joinGW, err := joinOrigin(o, *tunnelOrigin)
	if err != nil {
		return err
	}
	u, _ := url.Parse(o)
	db, err := openStore(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	idn, err := identityFromEnv(ctx, db)
	if err != nil {
		return err
	}
	defer idn.Close()
	km := keys.New(db, keys.Envelope(kr, db))
	// The instance record (RP ID, origin, operator workspace), the default workspace, the owner's account and the
	// owner's membership on both sides.
	boot, err := authn.InitInstance(ctx, db, idn, u.Hostname(), o, store.BootstrapParams{WorkspaceName: *workspaceName, Slug: store.DefaultSlug,
		OwnerHandle: *owner, Provision: provisionKeys(km)})
	if err != nil {
		return err
	}
	cfg = config{Workspace: core.WorkspaceID(boot.WorkspaceID), Owner: core.UserID(boot.OwnerID), Origin: o}
	if err := st.saveConfig(cfg); err != nil {
		return fmt.Errorf("ALERT: workspace %s was created but %s was not written: %w", boot.WorkspaceID, st.path("gateway.json"), err)
	}
	h, err := newHost(ctx, st, cfg, kr, db)
	if err != nil {
		return err
	}
	an, err := authn.New(authn.Config{Workspace: cfg.Workspace, Store: db, Identity: idn, Audit: h.alog, Keys: h.km, AllowUnboundSessions: true})
	if err != nil {
		return err
	}
	code, exp, err := an.NewEnrolCode(ctx, cfg.Owner)
	if err != nil {
		return err
	}
	if withUpstream {
		// The workspace's upstream provider: the owner's enrol code also links their identity there (POST
		// /v1/auth/upstream/begin, purpose link with enrol_code), which then signs them in.
		up, err := hostUpstream(h)
		if err != nil {
			return err
		}
		pv, _, err := setUpstream(ctx, up, upf, "upstream-", cfg.Owner, false)
		if err != nil {
			return fmt.Errorf("upstream provider: %w (the workspace is set up: kelso-gateway admin upstream set adds it)", err)
		}
		res.UpstreamIdP, res.UpstreamRedirectURI = string(pv.ID), up.RedirectURI()
	}
	res.Workspace, res.Bootstrapped, res.Owner = string(cfg.Workspace), true, *owner
	res.EnrolURL, res.EnrolCode, res.EnrolExpiresAt = strings.TrimSuffix(o, "/")+"/enrol", code, exp.UTC().Format(time.RFC3339)
	// The first broker's join token (16 Install, step 4): the installer joins the broker on this host with it.
	tok, err := mintJoinToken(ctx, db, idn, h.km, h.alog, cfg, h.gid, joinGW, tunnelhub.MaxJoinTokenTTL)
	if err != nil {
		return fmt.Errorf("join token: %w (kelso-gateway admin join-token makes one later)", err)
	}
	res.JoinGroup, res.JoinToken, res.JoinExpiresAt, res.JoinCommand = defaultBrokerGroup, tok.Token,
		tok.ExpiresAt.UTC().Format(time.RFC3339), tok.command()
	return finish()
}

// initResult is what init did. Its JSON is flat, with values free of quotes and backslashes (identities, ids,
// codes, URLs and a join command built from them), so the installer reads it with sed and no JSON tool.
type initResult struct {
	GatewayIdentity string `json:"gateway_identity"`
	IdentityCreated bool   `json:"identity_created"`
	Workspace       string `json:"workspace,omitempty"`
	Bootstrapped    bool   `json:"bootstrapped"`
	Owner           string `json:"owner,omitempty"`
	EnrolURL        string `json:"enrol_url,omitempty"`
	EnrolCode       string `json:"enrol_code,omitempty"`
	EnrolExpiresAt  string `json:"enrol_expires_at,omitempty"`
	JoinGroup       string `json:"join_group,omitempty"`
	JoinToken       string `json:"join_token,omitempty"`
	JoinExpiresAt   string `json:"join_expires_at,omitempty"`
	JoinCommand     string `json:"join_command,omitempty"`
	RecoveryKeySet  bool   `json:"recovery_key_set"`
	// UpstreamIdP and UpstreamRedirectURI name the upstream provider init --upstream added.
	UpstreamIdP         string `json:"upstream_idp,omitempty"`
	UpstreamRedirectURI string `json:"upstream_redirect_uri,omitempty"`
}

// print writes the result for people: the gateway, then what to copy (the enrol code, the join command), each in a
// block of its own, then the next step.
func (r initResult) print(p *termout.Printer, migrations string) error {
	p.Section("Gateway")
	ident := r.GatewayIdentity
	if r.IdentityCreated {
		ident += "  (new)"
	}
	ws := r.Workspace
	if r.Bootstrapped {
		ws += "  (new, owner " + r.Owner + ")"
	}
	p.Fields("identity", ident, "workspace", ws)
	label := "database" // once: a wrapped migration summary continues under it
	for l := range strings.Lines(migrations) {
		p.Fields(label, strings.TrimSpace(l))
		label = strings.Repeat(" ", len("database"))
	}
	p.Note("Keep the identity: CLIs and brokers pin it, and you compare it whenever one asks.")
	if r.EnrolCode != "" {
		p.Section("Enrol the owner's passkey")
		p.Copy("Open:", r.EnrolURL)
		p.Copy("Enrol code (single use, valid until "+hhmm(r.EnrolExpiresAt)+"):", r.EnrolCode)
		if r.UpstreamIdP != "" {
			p.Note("The code also links the owner's sign-in at the upstream provider (%s) instead of a passkey.", r.UpstreamIdP)
		}
	}
	if r.UpstreamRedirectURI != "" {
		p.Section("Upstream provider")
		p.Copy("Redirect URI to register at the provider:", r.UpstreamRedirectURI)
	}
	if r.JoinCommand != "" {
		p.Section("Join the first broker")
		p.Copy("Run on the broker's host (single use, valid until "+hhmm(r.JoinExpiresAt)+"):", r.JoinCommand)
	}
	if !r.RecoveryKeySet {
		p.Section("Next")
		p.Line("After enrolling, save the recovery key in the web admin (Account, Recovery key).")
		p.Note("It opens keyring backups. It is never printed here or written to a log.")
	}
	return p.Err()
}

// hhmm is an RFC 3339 time as 15:04 UTC.
func hhmm(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("15:04 MST")
}

// provisionKeys gives a new workspace its keys. The keyring creates no key by itself: the workspace's first version of each
// purpose is made here.
func provisionKeys(km *keys.Manager) store.Provision {
	return func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		if err := km.Backend(ctx, wsp); err != nil {
			return err
		}
		return km.Provision(ctx, q, wsp)
	}
}
