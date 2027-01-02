// Command kelso-gateway runs the Kelso gateway.
//
//	kelso-gateway init             create the state directory, the keyring and the gateway identity key, migrate the
//	                               database and bootstrap the workspace with its owner (prints an enrol code)
//	kelso-gateway serve            serve the REST API and the broker tunnel
//	kelso-gateway tls bind         record the TLS keys a terminating proxy presents (an ACME deploy hook runs it)
//	kelso-gateway identity rotate  rotate the gateway identity key (the old key signs the new one)
//	kelso-gateway admin …          host-side recovery: enrol codes, broker join tokens
//	kelso-gateway recovery-key …   show the recovery key's fingerprint, or make one on a terminal
//	kelso-gateway keys …           export the keyring sealed to the recovery key, restore it, rotate and prune the root key,
//	                               rotate the signing, MAC and data keys and follow the data keys' re-wrap jobs
//
// Settings come from flags or the environment (KELSO_STATE_DIR, KELSO_DATABASE_URL, KELSO_MIGRATE_DATABASE_URL,
// KELSO_ORIGIN). Secrets never come from flags: database URLs come from the environment only, or from a file the
// variable with a _FILE suffix names (KELSO_DATABASE_URL_FILE, as compose secrets mount them), which keeps them out
// of the process environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/hostenv"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "kelso-gateway:", err)
		}
		os.Exit(1)
	}
}

// defaultStateDir is the state directory when neither --state-dir nor KELSO_STATE_DIR names one.
const defaultStateDir = "/var/lib/kelso-gateway"

const usage = `usage: kelso-gateway <command> [flags]

commands:
  init              create the keyring and the gateway identity, migrate, bootstrap the workspace (--upstream
                    ISSUER --upstream-client-id … adds the workspace's upstream OpenID provider)
  serve             serve the web admin, the API and the broker tunnel (one process per database: it keeps
                    flows, statements and results in memory; see README.md)
  tls bind          record the TLS keys a terminating proxy presents (--cert FILE, up to 8)
  identity rotate   rotate the gateway identity key (--yes)
  admin enrol-code  print a single-use enrol code for an account (--account handle or e-mail; default the owner; --yes): passkey recovery
  admin join-token  print a single-use join token and command for the default broker group
  admin approve-broker  approve a broker of the default group that waits, with its SAS (--broker ID --sas SAS): what the
                    installer does for the broker it started on this host
  admin upstream    add, change, show or test the workspace's upstream OpenID provider (set|show|test; the
                    host-only path for issuer and client changes)
  admin confirmations  how step-ups and approvals are confirmed (set passkey|upstream, show; the host's path, with
                    no second person)
  recovery-key show whether the gateway has a recovery key, and its fingerprint
  recovery-key new  make a recovery key and print it, only to a terminal (--replace to replace one); the web
                    admin's Account page is the usual way
  admin apps        register, list, show or disable third-party app clients (add --automation …; see admin apps -h)
  admin restored    finish a database restore for outside products, offline; stop all managing apps and reset managed authority
  admin managing-apps  the apps that may run workspaces of their own: add, list, show, change, stop, start, add-key,
                    retire-key, connect-settings
  admin managed-workspaces  the workspaces those apps run: list, show, suspend, resume, delete, restore
  admin broker-pools  the processes that hold the stores of many workspaces: token, list, approve, revoke,
                    stores, settle
  admin access-limits  when an access ends by itself: show the limits, or apply stricter ones that wait (show|apply)
  admin browser-gone  list the browsers and browser workers that a workspace's deletion waits for, or say that one is
                    gone for good (--workspace W; --run RUN or --worker WORKER)
  admin audit-pin   say whether a workspace's audit log can still be signed (--workspace W), and decide if it can't:
                    take it as it is (--adopt), or let the workspace's deletion go on without it (--go-on-without);
                    --by NAME goes into the record
  admin audit-outbox  list the audit entries not yet in their workspace's log (--deliver; --drop ID --yes)
  admin unreachable-accounts  list the accounts that seem to belong to no workspace and that nobody can sign in to,
                    and when each may be removed (--json)
  admin audit-export  write the audit log up to its latest checkpoint for offline verification (--out FILE|-;
                    --from SEQ): kelso audit verify-approval --export FILE
  keys export       seal the keyring to the recovery key (--to-recovery-key --out FILE)
  keys restore      restore a keyring export into an empty state directory (--from FILE; the key on stdin;
                    --kms-key ARN seals it)
  keys seal         seal the keyring file with an AWS KMS key (--kms-key ARN), so that a copy of it doesn't open without
                    that key; the gateway then needs KMS to start. It doesn't protect a running machine. keys unseal
                    makes it a plain file again. Needs a keyring export first, or --without-recovery-copy
  keys rotate-root  rotate the root key and rewrap every workspace's keys under it, with the gateway stopped
                    (--rewrap-only finishes an interrupted run; ADR-0046)
  keys prune-root   retire the old root key versions no stored key and no backup still needs
                    (--backup-retention 30d; --dry-run), with the gateway stopped
  keys rotate-signing  rotate the workspace's signing keys (--purpose token-sign|grant-sign|log-sign|all;
                    --overlap 2h; --revoke-previous after a compromise), while the gateway runs (ADR-0047)
  keys rotate-mac   rotate the workspace's MAC keys (--purpose mac|event-cursor|all; --overlap 1d;
                    --revoke-previous after a compromise; --workspace W | --all), while the gateway runs (ADR-0053)
  keys rotate-workspace  rotate the keys that wrap stored data keys (--purpose data|event-queue|file-handle|all;
                    --workspace W | --all); the running gateway re-wraps the stored keys and retires the old ones
  keys rewrap status  the re-wrap jobs' progress (--workspace W | --all; --json)
  keys rewrap run   run the re-wrap jobs here to the end, resuming stuck ones (a stopped gateway, other workspaces)
  version           print the version`

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return flag.ErrHelp
	}
	if err := loadHostEnv(args, stderr); err != nil {
		return err
	}
	if !opensFilesFirst(args) {
		if err := becomeStateOwner(args, stderr); err != nil {
			return err
		}
	}
	switch args[0] {
	case "init":
		return cmdInit(ctx, args[1:], stdout, stderr)
	case "serve":
		return cmdServe(ctx, args[1:], stdout, stderr)
	case "tls":
		if len(args) > 1 && args[1] == "bind" {
			return cmdTLSBind(args[2:], stdout, stderr)
		}
	case "identity":
		if len(args) > 1 && args[1] == "rotate" {
			return cmdIdentityRotate(ctx, args[2:], stdout, stderr)
		}
	case "admin":
		if len(args) > 1 && args[1] == "restored" {
			return cmdRestored(ctx, args[2:], time.Now, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "enrol-code" {
			return cmdEnrolCode(ctx, args[2:], os.Stdin, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "upstream" {
			return cmdUpstream(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "confirmations" {
			return cmdConfirmations(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "join-token" {
			return cmdJoinToken(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "approve-broker" {
			return cmdApproveBroker(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "apps" {
			return cmdApps(ctx, args[2:], os.Stdin, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "browser-gone" {
			return cmdBrowserGone(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "audit-pin" {
			return cmdAuditPin(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "managing-apps" {
			return cmdManagingApps(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "managed-workspaces" {
			return cmdManagedWorkspaces(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "broker-pools" {
			return cmdBrokerPools(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "access-limits" {
			return cmdAccessLimits(ctx, args[2:], os.Stdin, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "audit-outbox" {
			return cmdAuditOutbox(ctx, args[2:], os.Stdin, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "unreachable-accounts" {
			return cmdUnreachableAccounts(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "audit-export" {
			return cmdAuditExport(ctx, args[2:], stdout, stderr)
		}
	case "recovery-key":
		if len(args) > 1 && (args[1] == "new" || args[1] == "show") {
			return cmdRecoveryKey(ctx, args[1], args[2:], stdout, stderr)
		}
	case "keys":
		if len(args) > 1 && (args[1] == "export" || args[1] == "restore") {
			return cmdKeys(ctx, args[1], args[2:], os.Stdin, stdout, stderr)
		}
		if len(args) > 1 && (args[1] == "seal" || args[1] == "unseal") {
			return cmdKeysSeal(ctx, args[1], args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "rotate-root" {
			return cmdKeysRotateRoot(ctx, args[2:], stdout, stderr)
		}
		if len(args) > 1 && args[1] == "prune-root" {
			return cmdKeysPruneRoot(ctx, args[2:], time.Now(), stdout, stderr)
		}
		if len(args) > 1 && args[1] == "rotate-signing" {
			return cmdKeysRotateSigning(ctx, args[2:], time.Now, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "rotate-mac" {
			return cmdKeysRotateMAC(ctx, args[2:], time.Now, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "rotate-workspace" {
			return cmdKeysRotateWorkspace(ctx, args[2:], time.Now, stdout, stderr)
		}
		if len(args) > 2 && args[1] == "rewrap" && (args[2] == "status" || args[2] == "run") {
			return cmdKeysRewrap(ctx, args[2], args[3:], time.Now, stdout, stderr)
		}
		if len(args) > 1 && args[1] == "rewrap" {
			if len(args) == 3 && (args[2] == "-h" || args[2] == "--help") {
				fmt.Fprint(stdout, rewrapUsage)
				return nil
			}
			fmt.Fprint(stderr, rewrapUsage)
			return errors.New("keys rewrap: status or run")
		}
	case "version":
		fmt.Fprintln(stdout, version)
		return nil
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, usage)
		return nil
	}
	fmt.Fprintln(stderr, usage)
	return fmt.Errorf("unknown command %q", args[0])
}

// secretEnv reads a secret setting: the variable name, or the file name+"_FILE" names (its content without the
// trailing newline). Setting both is an error, so a stale value never silently wins.
func secretEnv(name string) (string, error) {
	v, path := os.Getenv(name), os.Getenv(name+"_FILE")
	switch {
	case path == "":
		return v, nil
	case v != "":
		return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the secret file
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("%s_FILE: %s must hold one line", name, path)
	}
	return s, nil
}

// loadHostEnv reads the install's gateway.env (pkg/hostenv) when neither --state-dir nor KELSO_STATE_DIR names the
// state, so host commands such as admin enrol-code work on a binary install without sourcing it first.
// A root install's file that this user can't read is passed over with a note on stderr.
func loadHostEnv(args []string, stderr io.Writer) error {
	switch args[0] {
	case "version", "-h", "--help", "help":
		return nil
	}
	if os.Getenv("KELSO_STATE_DIR") != "" {
		return nil
	}
	for _, a := range args[1:] {
		if a == "--state-dir" || a == "-state-dir" || strings.HasPrefix(a, "--state-dir=") || strings.HasPrefix(a, "-state-dir=") {
			return nil
		}
	}
	f, err := hostenv.Load("gateway.env", os.Getenv, os.Setenv)
	if err == nil && f.Path == "" && f.Note != "" {
		_, _ = fmt.Fprintln(stderr, "kelso-gateway: note:", f.Note)
	}
	return err
}

// becomeStateOwner runs a command as the owner of the gateway's state, after the env file named it: on a root
// install the state belongs to the gateway's service user, and its keyring accepts no other uid, so root acts as that
// user (pkg/hostenv BecomeOwner), as kelso-broker does. Another user who doesn't own it gets an error that names
// the owner. The state directory is --state-dir, else KELSO_STATE_DIR, else the default.
func becomeStateOwner(args []string, stderr io.Writer) error {
	switch args[0] {
	case "version", "-h", "--help", "help":
		return nil
	}
	return dropToOwner(stateDirArg(args[1:]), stderr)
}

// opensFilesFirst lists the commands that take files the operator names (tls bind --cert, keys export --out, keys
// restore --from and KELSO_RECOVERY_KEY_FILE, admin apps add --jwks-file, admin managing-apps add and
// add-key/connect-settings, admin restored with its owner credential): they open those as the caller, then call dropToOwner
// themselves. Root keeps reaching what root can (certbot's 0700 live/, a file in /root) and the service user never opens them.
func opensFilesFirst(args []string) bool {
	if len(args) < 2 {
		return false
	}
	return (args[0] == "admin" && args[1] == "restored") || (args[0] == "tls" && args[1] == "bind") || (args[0] == "keys" && (args[1] == "export" || args[1] == "restore")) ||
		(args[0] == "admin" && args[1] == "apps" && len(args) > 2 && args[2] == "add") ||
		(args[0] == "admin" && args[1] == "managing-apps" && len(args) > 2 && takesKeyFiles(args[2]))
}

// dropToOwner makes a root caller the owner of the state in dir (pkg/hostenv BecomeOwner) and says so on stderr.
// Tests replace it to check that a command opened its files before.
var dropToOwner = func(dir string, stderr io.Writer) error {
	who, err := hostenv.BecomeOwner(dir)
	if err != nil {
		return err
	}
	if who != "" {
		_, _ = fmt.Fprintf(stderr, "kelso-gateway: running as %s, the owner of %s\n", who, dir)
	}
	return nil
}

// stateDirArg is the state directory a command will use: its --state-dir flag, else KELSO_STATE_DIR, else the
// default. A value after "--" is not a flag.
func stateDirArg(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		for _, f := range []string{"--state-dir", "-state-dir"} {
			if a == f && i+1 < len(args) {
				return args[i+1]
			}
			if v, ok := strings.CutPrefix(a, f+"="); ok {
				return v
			}
		}
	}
	return env("KELSO_STATE_DIR", defaultStateDir)
}

// envDuration is a duration from the environment, or def when unset.
func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

// envUint is an unsigned integer from the environment, or def when unset.
func envUint(name string, def uint64) (uint64, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}

// envBool is true or false from the environment, false when unset.
func envBool(name string) (bool, error) {
	v := os.Getenv(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: true or false", name)
	}
	return b, nil
}

// dbOptions are the options every command opens the database with.
func dbOptions() (store.Options, error) {
	insecure, err := envBool("KELSO_DATABASE_ALLOW_UNVERIFIED_TLS")
	return store.Options{AllowUnverifiedTLS: insecure}, err
}

// openStore opens the workspace pool (the kelso_app role).
func openStore(ctx context.Context, dsn string) (*store.Store, error) {
	opts, err := dbOptions()
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, dsn, opts)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
