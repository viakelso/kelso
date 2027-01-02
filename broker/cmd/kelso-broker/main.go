// Command kelso-broker runs a kelso broker: it joins a gateway, keeps the tunnel up, executes granted calls with
// the credentials it holds, and is the only place broker-local state can be widened (by its local operator).
//
// Usage:
//
//	kelso-broker [--state-dir DIR] <command> [flags]
//
//	join --gateway URL --token kelso_join_… --gateway-identity kelso-gw:… --trust-bundle-hash HASH
//	run
//	status
//	connection add --connector ID [--major N] [--config k=v]… [--ceiling FILE] [--label L] [--preset P]
//	connection set <id>|--connection <id> [--config k=v]… [--status active|disabled] [--account ID] [--allow-shared-account=BOOL] [--file-host URL]…
//	connection enable|disable|delete <id>|--connection <id>
//	connection upgrade <id>|--connection <id> --major N [--account ID]
//	connection list
//	ceiling show --connection <id>
//	ceiling apply --connection <id> [--file FILE]   (JSON on stdin by default)
//	ceiling apply --connection <id> --allow-changes (opens it for changes; its other limits stay)
//	settings show
//	settings apply [--file FILE]                    (JSON on stdin by default)
//	settings apply --own-cap|--follow-app           (in a managing app's store in a pool: whose creation cap counts)
//	consent list [--connection <id>]
//	consent withdraw --connection <id> [--slot S] (--product ID | --workspace) [--up-to N]
//	host-list show
//	host-list apply [--file FILE]                   (JSON on stdin by default)
//	credential set --connection <id> [--slot S] [--kind token|app] [--client-id ID]   (secret on stdin)
//	credential set --connection <id> --slot app --app-from <connection>              (share an OAuth app)
//	credential delete --connection <id> [--slot S]
//	oauth start --connection <id> [--slot S] [--scopes a,b]
//	state log [--from N] [--export FILE|- [--since 24h|TIME]]
//	receipts export --out FILE|- [--from N] [--since 24h|TIME]
//	trust repin [--gateway-identity kelso-gw:…] [--bundle FILE --bundle-hash HASH]
//	trust revoke-key <kid>
//	pool setup|run|status|managing-app|ordinary|host-list|sign-in-servers|oauth-app|limits|store|repin
//	keys seal --kms-key ARN --without-recovery-copy | keys unseal (while the broker or pool is stopped)
//	resolve HOST
//	version
//
// Commands that change state reach the running broker over its control socket, or open the state directory
// directly when no broker runs. status never opens it: without a running broker it says so ("running": false).
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/hostenv"
	"viakelso.com/kelso/pkg/tunnelwire"
)

const accountUsage = "move the account pin ('' removes it); check the connection right after, because until then rules see the id as given here"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	e := &env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
	code := 1
	if err := e2eOptions(e); err != nil {
		_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
	} else {
		code = cli(ctx, os.Args[1:], e)
	}
	stop()
	os.Exit(code)
}

func goos() string { return runtime.GOOS }

func proxyFromEnv() func(*http.Request) (*url.URL, error) { return http.ProxyFromEnvironment }

// env is the process's I/O and the parts tests replace.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	opts           options
	getenv         func(string) string
	logTo          io.Writer // nil: os.Stderr
	// exportOut is an export's --out file, opened before root becomes the broker's user (exportOutFile).
	exportOut     *os.File
	exportOutPath string
}

func (e *env) env(k string) string {
	if e.getenv != nil {
		return e.getenv(k)
	}
	return os.Getenv(k)
}

// secret reads a secret setting from the variable name, or from the file name+"_FILE" names (one line), so an
// installer passes it without a command line or an environment value others may read. Both set is an error.
func (e *env) secret(name string) (string, error) {
	v, path := e.env(name), e.env(name+"_FILE")
	switch {
	case path == "":
		return v, nil
	case v != "":
		return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the secret file
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("%s_FILE: the file must hold one line", name)
	}
	return s, nil
}

const usage = `usage: kelso-broker [--state-dir DIR] <command> [flags]

commands:
  join             enrol this host with a gateway
  run              run the broker
  status           show the broker id, gateway and SAS, whether it runs, and the running broker's keyset and file hosts
  sources          list the running broker's watch sources: state, next poll, last poll
  connection       add | set | enable | disable | upgrade | delete | list
  ceiling          show | apply
  settings         show | apply
  credential       set | delete
  oauth            start
  state            log
  receipts         export
  trust            repin | revoke-key
  approvers        show | pin | clear   (owner passkeys that may confirm self-hosted connections)
  consent          list | withdraw       (for whom people agreed to a credential's use; withdrawn only here)
  host-list        show | apply          (which apps belong to which product, on a host that serves several; set only here)
  manage           show | set MODE | reset   (how much the gateway may manage: remote, confirmed, local; set only here)
  lock             set CONNECTION | clear CONNECTION   (a maximum ceiling the gateway can't exceed; set only here)
  limit            reset ACCOUNT | reset --all   (replace an account's limits that can't be read; in a broker pool)
  keys             seal | unseal   (protect the keyring file with an AWS KMS key, and back, while the broker or pool is stopped)
  pool             setup | run | status | managing-app | ordinary | host-list | sign-in-servers | oauth-app | limits | store | repin   (the stores of many workspaces in one process)
  resolve HOST     print the addresses HOST resolves to, as the broker's own dial does (no state needed)
  version          print the release, the source commit and the protocols it speaks (no state needed)

Run kelso-broker <command> <subcommand> -h for a command's flags.
`

// cli runs one command and returns the exit status.
func cli(ctx context.Context, args []string, e *env) int {
	global := flag.NewFlagSet("kelso-broker", flag.ContinueOnError)
	global.SetOutput(e.stderr)
	global.Usage = func() { _, _ = fmt.Fprint(e.stderr, usage) }
	dirFlag := global.String("state-dir", "", "state directory (default $KELSO_BROKER_HOME or ~/.kelso-broker)")
	if err := global.Parse(args); err != nil {
		return 2
	}
	rest := global.Args()
	if len(rest) == 0 {
		global.Usage()
		return 2
	}
	if rest[0] == "resolve" {
		return resolveHost(ctx, rest[1:], e)
	}
	if rest[0] == "version" {
		return printVersion(rest[1:], e)
	}
	if *dirFlag == "" && os.Getenv("KELSO_BROKER_HOME") == "" && e.getenv == nil {
		// A binary install's broker.env names the state directory (pkg/hostenv); tests pass --state-dir.
		f, err := hostenv.Load("broker.env", os.Getenv, os.Setenv)
		if err != nil {
			_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
			return 1
		}
		if f.Path == "" && f.Note != "" {
			_, _ = fmt.Fprintln(e.stderr, "kelso-broker: note:", f.Note)
		}
	}
	dir, err := stateDir(*dirFlag)
	if err != nil {
		_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
		return 1
	}
	if e.getenv == nil {
		// An export's file is the invoking user's (root's directory, where the hint runs it): open it before root
		// becomes the broker's user, who couldn't create it there.
		if os.Geteuid() == 0 {
			if err := e.openExportOut(rest); err != nil {
				_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
				return 1
			}
			defer func() {
				if e.exportOut != nil {
					_ = e.exportOut.Close()
				}
			}()
		}
		// Root on a root install: act as the broker's service user, whose state it is.
		who, err := hostenv.BecomeOwner(dir)
		if err != nil {
			_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", e.discardExportOut(err))
			return 1
		}
		if who != "" {
			_, _ = fmt.Fprintf(e.stderr, "kelso-broker: running as %s, the owner of %s\n", who, dir)
		}
	}
	if compose, _ := strconv.ParseBool(e.env("KELSO_COMPOSE")); compose {
		e.fitMessages(dir, rest[0])
	}
	if err := runCommand(ctx, dir, rest, e); err != nil {
		err = e.discardExportOut(err)
		var ue usageError
		if errors.As(err, &ue) {
			_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
			return 2
		}
		_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
		return 1
	}
	return 0
}

// resolveHost is `kelso-broker resolve HOST`: the addresses HOST resolves to with the resolver the broker's tunnel
// dial uses (net.DefaultResolver, whose configuration this binary reads as the broker does), one per line. The
// installer runs it before joining, so "no such host" shows up before anything is installed, not at join. Exit 1
// means the name doesn't exist (no such host); exit 3 any other failure (a timeout, SERVFAIL), which may pass.
func resolveHost(ctx context.Context, args []string, e *env) int {
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(e.stderr, "usage: kelso-broker resolve HOST")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, args[0])
	if err != nil {
		_, _ = fmt.Fprintln(e.stderr, "kelso-broker:", err)
		if de, ok := errors.AsType[*net.DNSError](err); ok && de.IsNotFound {
			return 1
		}
		return 3
	}
	for _, a := range addrs {
		_, _ = fmt.Fprintln(e.stdout, a)
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func newFlags(name string, e *env) *flag.FlagSet {
	fs := flag.NewFlagSet("kelso-broker "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

// parse parses flags, taking a leading positional argument (an id) when wantID is set.
func parse(fs *flag.FlagSet, args []string, wantID bool) (string, error) {
	var id, flagID string
	if wantID && strings.HasPrefix(fs.Name(), "kelso-broker connection ") {
		// Like the commands that name a connection with --connection (ceiling, credential, oauth).
		fs.StringVar(&flagID, "connection", "", "connection id (or give it as the argument)")
	}
	if wantID && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return "", usageError{err.Error()}
	}
	if wantID && id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return "", usageError{err.Error()}
		}
	}
	if fs.NArg() > 0 {
		return "", usagef("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	if flagID != "" {
		if id != "" && id != flagID {
			return "", usagef("%s: the argument %q and --connection %q name different connections", fs.Name(), id, flagID)
		}
		id = flagID
	}
	if wantID && id == "" {
		return "", usagef("%s: missing id", fs.Name())
	}
	return id, nil
}

func configMap(kv multi) (map[string]string, error) {
	if len(kv) == 0 {
		return nil, nil
	}
	m := map[string]string{}
	for _, s := range kv {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usagef("--config takes key=value, got %q", s)
		}
		m[k] = v
	}
	return m, nil
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const maxJSONInput = 1 << 20

// readJSONInput reads one JSON document (YAML is not accepted; JSON is valid YAML) from a file or stdin.
func readJSONInput(file string, e *env, v any) error {
	r := e.stdin
	if file != "" && file != "-" {
		f, err := os.Open(file) //nolint:gosec // G304: the operator's file
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxJSONInput+1))
	if err != nil {
		return fmt.Errorf("input: %w", err)
	}
	if len(b) > maxJSONInput {
		return fmt.Errorf("input: larger than %d KiB", maxJSONInput>>10)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("input: %w (expected JSON)", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("input: something follows the JSON document (expected one alone)")
	}
	return nil
}

// readSecret reads a secret from stdin: one line, without echo on a terminal. On a terminal it first prints what
// is asked (ask, which may be empty) and prompts with label.
func readSecret(e *env, label string, ask func() string) ([]byte, error) {
	if f, ok := e.stdin.(*os.File); ok {
		if restore, tty := noEcho(f); tty {
			if a := ask(); a != "" {
				_, _ = fmt.Fprintln(e.stderr, a)
			}
			_, _ = fmt.Fprint(e.stderr, label+" (input hidden): ")
			defer func() { restore(); _, _ = fmt.Fprintln(e.stderr) }()
		}
	}
	b, err := bufio.NewReader(io.LimitReader(e.stdin, 64<<10)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) == 0 {
		return nil, errors.New("no secret on stdin")
	}
	return b, nil
}

// secretLabel names what the prompt reads for a slot.
func secretLabel(slot string) string {
	switch slot {
	case brokerlocal.SlotApp, brokerlocal.SlotMCPApp:
		return "Client secret"
	case brokerlocal.SlotDefault:
		return "Token"
	}
	return "Secret"
}

// credentialTarget asks where the connection goes, before its secret is typed: the prompt shows it, and the secret is
// stored only while that holds.
func (e *env) credentialTarget(ctx context.Context, dir, con string) (credentialTargetJSON, error) {
	var out credentialTargetJSON
	resp, err := execute(ctx, dir, e.opts, "credential.target", idArgs{ID: con})
	if err != nil {
		return out, err
	}
	if !resp.OK {
		return out, refusedError(resp)
	}
	return out, json.Unmarshal(resp.Result, &out)
}

// secretAsk says what the slot of the connection holds and where to get it, from the connector's setup guide
// (manifests.SecretPrompt), as far as that is known, and where the broker sends it.
func secretAsk(rec recordJSON, destination []string, slot string) string {
	ask := secretAskText(rec.ID, rec.Connector, int(rec.Major), slot)
	// Where the secret goes comes from this broker's own record, never from the gateway (26 Security analysis).
	servers, files := brokerlocal.DestinationServers(destination, slot)
	if len(servers) > 0 {
		ask += "\nThe broker sends it only to " + strings.Join(servers, " and ")
		if len(files) > 0 {
			ask += ", and also sends it to " + strings.Join(files, " and ") + " for files"
		}
		ask = strings.TrimSpace(ask + ".")
	}
	return ask
}

// secretAskText is secretAsk's text for a connection of a connector.
func secretAskText(con, connector string, major int, slot string) string {
	secrets, ok := manifests.SecretPrompt(connector, major, slot)
	if !ok {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Connection %s (%s v%d), slot %s, asks for ", con, connector, major, slot)
	if len(secrets) == 1 {
		fmt.Fprintf(&b, "%s.\nGet it at %s: %s.", secrets[0].Asks, secrets[0].Link.URL, secrets[0].Where)
		return b.String()
	}
	b.WriteString("one of:")
	for _, s := range secrets {
		fmt.Fprintf(&b, "\n  - %s. Get it at %s: %s.", s.Asks, s.Link.URL, s.Where)
	}
	return b.String()
}

// joinFlags reads what join and pool setup take.
func joinFlags(fs *flag.FlagSet, args []string, e *env) (joinArgs, error) {
	var in joinArgs
	fs.StringVar(&in.Gateway, "gateway", "", "gateway URL")
	fs.StringVar(&in.Token, "token", "", "join token; other users of the host can see it in the process list, so "+
		"prefer KELSO_JOIN_TOKEN_FILE, the name of a file that holds it (or KELSO_JOIN_TOKEN)")
	fs.StringVar(&in.GatewayIdentity, "gateway-identity", "", "gateway identity, kelso-gw:…")
	fs.StringVar(&in.TrustBundleHash, "trust-bundle-hash", "", "trust bundle hash from the join token")
	fs.BoolVar(&in.BindingOnly, "binding-only", false, "the gateway certificate is self-signed or from a private CA: trust the identity-signed TLS binding alone")
	fs.StringVar(&in.CAFile, "ca-file", "", "extra PEM roots for the gateway certificate")
	var allow multi
	fs.Var(&allow, "allow-private-host", "a service host that may resolve to a private address (repeatable)")
	fs.StringVar(&in.KMSKey, "kms-key", "", "make the keyring sealed from the start: "+kmsKeyUsage)
	fs.BoolVar(&in.Rejoin, "rejoin", false, "enrol an already joined broker again, with a new join token; it keeps its identity and state")
	if _, err := parse(fs, args, false); err != nil {
		return in, err
	}
	if in.Token == "" {
		tok, err := e.secret("KELSO_JOIN_TOKEN")
		if err != nil {
			return in, err
		}
		in.Token = tok
	}
	in.AllowPrivate = allow
	return in, nil
}

// runFlags reads what run and pool run take into e.opts.
func (e *env) runFlags(fs *flag.FlagSet, args []string) error {
	maxResp := fs.String("max-response-mib", e.env("KELSO_BROKER_MAX_RESPONSE_MIB"),
		"this broker's ceiling on a call's response size, in MiB, 1 to 1024 (KELSO_BROKER_MAX_RESPONSE_MIB); "+
			"the smaller of it and the gateway's applies. Default: none, the gateway's")
	maxReq := fs.String("max-request-mib", e.env("KELSO_BROKER_MAX_REQUEST_MIB"),
		"this broker's ceiling on the size of a call's request body, in MiB, 1 to 64 (KELSO_BROKER_MAX_REQUEST_MIB); "+
			"the smaller of it and the gateway's applies, and a larger request is refused. Default: none, the gateway's")
	mailNesting := fs.String("mail-max-nesting", e.env("KELSO_BROKER_MAIL_MAX_NESTING"),
		"how deep the parts of a message may nest in a mail server's answer, at least 1 "+
			"(KELSO_BROKER_MAIL_MAX_NESTING). Default: "+strconv.Itoa(mail.DefaultMaxNesting))
	mailAnswer := fs.String("mail-max-answer-mib", e.env("KELSO_BROKER_MAIL_MAX_ANSWER_MIB"),
		"the most a mail server's answer may take besides message bodies, in MiB, at least 1 "+
			"(KELSO_BROKER_MAIL_MAX_ANSWER_MIB); never more than the response size. Default: "+
			strconv.Itoa(mail.DefaultMaxAnswer>>20))
	mailReply := fs.String("mail-max-reply-kib", e.env("KELSO_BROKER_MAIL_MAX_REPLY_KIB"),
		"the most a submission server's reply may take, in KiB, at least 16, as the TLS handshake counts "+
			"(KELSO_BROKER_MAIL_MAX_REPLY_KIB). Default: "+strconv.Itoa(mail.DefaultMaxReply>>10))
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	if *maxResp != "" {
		n, err := strconv.ParseUint(*maxResp, 10, 64)
		if err != nil || n<<20 < tunnelwire.MinMaxResponse || n > tunnelwire.MaxMaxResponse>>20 {
			return usagef("--max-response-mib (KELSO_BROKER_MAX_RESPONSE_MIB) is a whole number of MiB from 1 to 1024")
		}
		e.opts.maxResponse = n << 20
	}
	if *maxReq != "" {
		n, err := strconv.ParseUint(*maxReq, 10, 64)
		if err != nil || n > tunnelwire.MaxMaxRequest>>20 || tunnelwire.CheckMaxRequest(n<<20) != nil {
			return usagef("--max-request-mib (KELSO_BROKER_MAX_REQUEST_MIB) is a whole number of MiB from 1 to 64")
		}
		e.opts.maxRequest = n << 20
	}
	nesting, err := atLeast(*mailNesting, 1, 1, "--mail-max-nesting (KELSO_BROKER_MAIL_MAX_NESTING)")
	if err != nil {
		return err
	}
	e.opts.mailNesting = int(nesting)
	e.opts.mailAnswer, err = atLeast(*mailAnswer, 1, 1<<20, "--mail-max-answer-mib (KELSO_BROKER_MAIL_MAX_ANSWER_MIB)")
	if err != nil {
		return err
	}
	e.opts.mailReply, err = atLeast(*mailReply, 16, 1<<10, "--mail-max-reply-kib (KELSO_BROKER_MAIL_MAX_REPLY_KIB)")
	if err != nil {
		return err
	}
	e.opts.keyPatience = runPatience
	if e.opts.log == nil {
		level, err := logLevel(e.env("KELSO_BROKER_LOG_LEVEL"))
		if err != nil {
			return err
		}
		e.opts.log = slog.New(slog.NewTextHandler(cmp.Or[io.Writer](e.logTo, os.Stderr), &slog.HandlerOptions{Level: level}))
	}
	return nil
}

// givenFlags returns the names of the flags that were on the command line.
func givenFlags(fs *flag.FlagSet) map[string]bool {
	out := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { out[f.Name] = true })
	return out
}

// runCommand dispatches a command line.
func runCommand(ctx context.Context, dir string, args []string, e *env) error {
	cmd, sub := args[0], ""
	rest := args[1:]
	if cmd == "pool" {
		return poolCommand(ctx, dir, rest, e)
	}
	grouped := map[string]bool{"connection": true, "ceiling": true, "settings": true, "credential": true, "oauth": true,
		"state": true, "trust": true, "receipts": true, "approvers": true, "consent": true, "host-list": true, "manage": true, "lock": true, "limit": true, "keys": true}
	if grouped[cmd] {
		if len(rest) == 0 {
			return usagef("%s: missing subcommand", cmd)
		}
		sub, rest = rest[0], rest[1:]
	}
	name := strings.TrimSpace(cmd + " " + sub)
	fs := newFlags(name, e)
	call := func(c string, a any) error { return e.call(ctx, dir, c, a) }
	// A new command also goes into hostGrammar in conformance/e2e/hosthints_test.go and, if a text of kelso names it, into the
	// install suite's HOST_COMMANDS (web/apps/admin/e2e-install). Otherwise the end-to-end tests fail.
	switch name {
	case "join":
		registerOnly := fs.Bool("register-only", false, "register, print the broker id and SAS as one line of JSON and end, without "+
			"waiting for the approval; the same join run again completes it once the broker is approved")
		allowChanges := fs.Bool("allow-changes", false, "connections added over the gateway from now on may also change things, upload files, send "+
			"requests kelso doesn't recognise and use the services' own tools (default: read only; the settings on this host change it later)")
		in, err := joinFlags(fs, rest, e)
		if err != nil {
			return err
		}
		in.RegisterOnly, in.AllowChanges = *registerOnly, *allowChanges
		return join(ctx, dir, in, e.opts, e.stdout)
	case "run":
		if err := e.runFlags(fs, rest); err != nil {
			return err
		}
		a, err := openApp(ctx, dir, e.opts)
		if errors.Is(err, context.Canceled) {
			return nil // stopped while it waited for the state file
		}
		if err != nil {
			return err
		}
		defer a.close()
		return a.run(ctx)
	case "status":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if err := pendingStatus(dir, e.stdout); err != nil {
			return err
		}
		return call("status", struct{}{})
	case "keys seal":
		key := fs.String("kms-key", "", kmsKeyUsage)
		without := fs.Bool("without-recovery-copy", false, "needed, since a broker can't make a recovery copy: if the KMS key is lost, every account has to be connected again")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if *key == "" {
			return usagef("keys seal needs --kms-key, %s", kmsKeyUsage)
		}
		return sealKeyring(ctx, dir, *key, *without, e.opts, e.stdout)
	case "keys unseal":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return sealKeyring(ctx, dir, "", false, e.opts, e.stdout)
	case "sources":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("sources", struct{}{})
	case "connection add":
		var in connectionAddArgs
		var cfg multi
		var ceilingFile string
		fs.StringVar(&in.Connector, "connector", "", "connector id, e.g. github")
		fs.UintVar(&in.Major, "major", 1, "manifest major version")
		fs.Var(&cfg, "config", "connector config key=value (repeatable)")
		fs.StringVar(&in.Scope, "scope", "", "shared (default) or personal")
		fs.StringVar(&in.Owner, "owner", "", "usr_… for a personal connection")
		fs.StringVar(&ceilingFile, "ceiling", "", "ceiling JSON file ('-' for stdin); default: the creation cap")
		fs.BoolVar(&in.AllowSharedAccount, "allow-shared-account", false, "allow an account another connection pins")
		fs.StringVar(&in.Label, "label", "", "label reported to the gateway")
		fs.StringVar(&in.Preset, "preset", "", "preset hint reported to the gateway")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		var err error
		if in.Config, err = configMap(cfg); err != nil {
			return err
		}
		if ceilingFile != "" {
			in.Ceiling = &ceilingJSON{}
			if err := readJSONInput(ceilingFile, e, in.Ceiling); err != nil {
				return err
			}
		}
		return call("connection.add", in)
	case "connection set":
		var in connectionSetArgs
		var cfg multi
		var st, account, scope, owner, shared string
		fs.Var(&cfg, "config", "connector config key=value (repeatable)")
		fs.StringVar(&st, "status", "", "active or disabled")
		fs.StringVar(&account, "account", "\x00", accountUsage)
		fs.StringVar(&shared, "allow-shared-account", "", "true or false")
		fs.StringVar(&scope, "scope", "", "shared or personal")
		fs.StringVar(&owner, "owner", "\x00", "usr_… owner of a personal connection")
		fs.Var((*multi)(&in.FileHosts), "file-host", "an extra file host for downloads' redirects, https://host/prefix/ (repeatable; - clears)")
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		in.ID = id
		if in.Config, err = configMap(cfg); err != nil {
			return err
		}
		if st != "" {
			in.Status = &st
		}
		if account != "\x00" {
			in.Account = &account
		}
		if owner != "\x00" {
			in.Owner = &owner
		}
		if scope != "" {
			in.Scope = &scope
		}
		switch shared {
		case "":
		case "true", "false":
			b := shared == "true"
			in.AllowSharedAccount = &b
		default:
			return usagef("--allow-shared-account takes true or false")
		}
		return call("connection.set", in)
	case "connection enable", "connection disable":
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		st := "active"
		if sub == "disable" {
			st = "disabled"
		}
		return call("connection.set", connectionSetArgs{ID: id, Status: &st})
	case "connection upgrade":
		var major uint
		var account string
		fs.UintVar(&major, "major", 0, "the new manifest major version")
		fs.StringVar(&account, "account", "\x00", accountUsage)
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		if major == 0 {
			return usagef("connection upgrade: --major is required")
		}
		in := connectionUpgradeArgs{ID: id, Major: major}
		if account != "\x00" {
			in.Account = &account
		}
		return call("connection.upgrade", in)
	case "connection delete":
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		return call("connection.delete", idArgs{ID: id})
	case "connection list":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("connection.list", struct{}{})
	case "ceiling show":
		var in connectionArgs
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		resp, err := execute(ctx, dir, e.opts, "ceiling.show", in)
		if err != nil {
			return err
		}
		return e.printCeiling(resp)
	case "ceiling apply":
		var in ceilingApplyArgs
		var file string
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&file, "file", "", "ceiling JSON file (default stdin)")
		fs.BoolVar(&in.AllowChanges, "allow-changes", false, "let this connection change things, upload files, send requests kelso doesn't "+
			"recognise and use the service's own tools; its other limits stay, and no JSON is read")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if in.Connection == "" {
			return usagef("ceiling apply: --connection is required")
		}
		if in.AllowChanges {
			if file != "" {
				return usagef("ceiling apply: --allow-changes takes no --file")
			}
			return call("ceiling.apply", in)
		}
		if err := readJSONInput(file, e, &in.Ceiling); err != nil {
			return err
		}
		return call("ceiling.apply", in)
	case "settings show":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("settings.show", struct{}{})
	case "settings apply":
		var in settingsApplyArgs
		var file string
		fs.StringVar(&file, "file", "", "settings JSON file (default stdin)")
		fs.BoolVar(&in.OwnCap, "own-cap", false, "in a pool: keep the creation cap this store has now, whatever its managing app's becomes; reads no JSON")
		fs.BoolVar(&in.FollowApp, "follow-app", false, "in a pool: go by the managing app's creation cap again; reads no JSON")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if in.OwnCap || in.FollowApp {
			if in.OwnCap && in.FollowApp || file != "" {
				return usagef("settings apply: give one of --own-cap, --follow-app and --file")
			}
			return call("settings.apply", in)
		}
		if err := readJSONInput(file, e, &in.Settings); err != nil {
			return err
		}
		return call("settings.apply", in)
	case "credential set":
		var in credentialSetArgs
		var scopes string
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&in.Slot, "slot", "default", "credential slot")
		fs.StringVar(&in.Kind, "kind", "", "token (default) or app")
		fs.StringVar(&in.ClientID, "client-id", "", "OAuth app client id (slot app or mcp_app)")
		fs.StringVar(&scopes, "scopes", "", "scopes the token carries, comma separated")
		fs.StringVar(&in.AppFrom, "app-from", "", "share the OAuth app of this connection (slot app or mcp_app; no secret is read)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if in.Connection == "" {
			return usagef("credential set: --connection is required")
		}
		in.Scopes = splitList(scopes)
		if in.AppFrom != "" {
			if in.Slot == brokerlocal.SlotDefault {
				in.Slot = brokerlocal.SlotApp
			}
			return call("credential.set", in)
		}
		target, err := e.credentialTarget(ctx, dir, in.Connection)
		if err != nil {
			return err
		}
		in.Destination = target.Destination
		secret, err := readSecret(e, secretLabel(in.Slot), func() string { return secretAsk(target.Record, target.Destination, in.Slot) })
		if err != nil {
			return err
		}
		in.Secret = secret
		defer clear(secret)
		return call("credential.set", in)
	case "credential delete":
		var in slotArgs
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&in.Slot, "slot", "default", "credential slot")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("credential.delete", in)
	case "oauth start":
		var in oauthStartArgs
		var scopes string
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&in.Slot, "slot", "", "credential slot (default)")
		fs.StringVar(&scopes, "scopes", "", "scopes to request, comma separated, such as read,write (default: all of the sign-in's)")
		fs.StringVar(&in.Variant, "variant", "", "the kind of sign-in: the manifest's OAuth variant to run (default: the kind the connection has now; for a first sign-in, the first whose scopes hold the requested ones)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		in.Scopes = splitList(scopes)
		return call("oauth.start", in)
	case "state log":
		v := exportFlags(name, fs)
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if v.out == "" {
			if v.since != "" {
				return usagef("state log: --since needs --export")
			}
			return call("state.log", stateLogArgs{From: v.from})
		}
		ms, err := sinceMs(v.since, time.Now())
		if err != nil {
			return err
		}
		return e.writeExport(ctx, dir, "state.export", logExportArgs{From: v.from, Since: ms}, v.out)
	case "receipts export":
		v := exportFlags(name, fs)
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		ms, err := sinceMs(v.since, time.Now())
		if err != nil {
			return err
		}
		return e.writeExport(ctx, dir, "receipts.export", logExportArgs{From: v.from, Since: ms}, v.out)
	case "trust repin":
		var in trustRepinArgs
		var bundle string
		fs.StringVar(&in.GatewayIdentity, "gateway-identity", "", "the gateway identity to pin, kelso-gw:…")
		fs.StringVar(&bundle, "bundle", "", "trust bundle file (with --bundle-hash)")
		fs.StringVar(&in.BundleHash, "bundle-hash", "", "the trust bundle's hash, base64url")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if (bundle == "") != (in.BundleHash == "") {
			return usagef("trust repin: --bundle and --bundle-hash go together")
		}
		if bundle != "" {
			b, err := os.ReadFile(bundle) //nolint:gosec // G304: the operator's file
			if err != nil {
				return err
			}
			in.Bundle = b
		}
		return call("trust.repin", in)
	case "approvers show", "approvers clear":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("approvers."+sub, struct{}{})
	case "approvers pin":
		var in pinArgs
		fs.StringVar(&in.Expect, "expect", "", "the digest of the offer you reviewed, as approvers show prints it")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("approvers.pin", in)
	case "consent list":
		var in connectionArgs
		fs.StringVar(&in.Connection, "connection", "", "connection id (default: all)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("consent.list", in)
	case "consent withdraw":
		var in consentWithdrawArgs
		fs.StringVar(&in.Connection, "connection", "", "connection id")
		fs.StringVar(&in.Slot, "slot", brokerlocal.SlotDefault, "credential slot")
		fs.StringVar(&in.Product, "product", "", "withdraw the consent for this product, by its id in the host's list")
		fs.BoolVar(&in.Workspace, "workspace", false, "withdraw the consent for the workspace: kelso itself and people's programs")
		fs.Uint64Var(&in.UpTo, "up-to", 0, "withdraw only consents up to this number, as an earlier withdrawal printed it (default: all so far)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if givenFlags(fs)["up-to"] && in.UpTo == 0 {
			return usagef("consent withdraw: --up-to is a consent's number, from 1 on")
		}
		if err := in.check(); err != nil {
			return err
		}
		return call("consent.withdraw", in)
	case "host-list show":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("host-list.show", struct{}{})
	case "host-list apply":
		var in hostListJSON
		var file string
		fs.StringVar(&file, "file", "", "the whole list as JSON, as host-list show prints it (default stdin)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if err := readJSONInput(file, e, &in); err != nil {
			return err
		}
		return call("host-list.apply", in)
	case "manage show":
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("manage.show", struct{}{})
	case "manage set":
		mode, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		if !brokerlocal.ValidMode(mode) {
			return usagef("manage set MODE: remote, confirmed or local")
		}
		return call("manage.set", modeArgs{Mode: mode})
	case "manage reset":
		var in modeArgs
		fs.StringVar(&in.Mode, "mode", "", "the mode to reset to: remote, confirmed or local (the lock of every connection is cleared; in a broker pool those of accounts stay)")
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		if !brokerlocal.ValidMode(in.Mode) {
			return usagef("manage reset: --mode is remote, confirmed or local")
		}
		return call("manage.reset", in)
	case "lock set":
		var in lockArgs
		var frozen bool
		fs.StringVar(&in.Access, "access", "", "lower the maximum access to read")
		fs.StringVar(&in.Raw, "raw", "", "lower the maximum raw HTTP to deny")
		fs.StringVar(&in.MCP, "mcp", "", "lower the maximum MCP to deny")
		fs.BoolVar(&frozen, "frozen", false, "lock at the current ceiling, exactly")
		fs.BoolVar(&in.Full, "full", false, "also keep the credential as set here: the gateway may only narrow or disable")
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		if in.Access == "" && in.Raw == "" && in.MCP == "" && !frozen && !in.Full {
			return usagef("lock set: choose --access read, --raw deny, --mcp deny, --frozen or --full")
		}
		in.Connection = id
		return call("lock.set", in)
	case "lock clear":
		var in lockClearArgs
		fs.BoolVar(&in.Account, "account", false, "end all locks of an account, those of deleted connections too (in a broker pool): of the connection's now, or of the one named by its id from manage show")
		id, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		in.Connection = id
		return call("lock.clear", in)
	case "limit reset":
		var in limitResetArgs
		fs.BoolVar(&in.All, "all", false, "replace the limits of every account, after the pool's limits file was lost")
		id, err := parse(fs, rest, true)
		if in.All && id == "" {
			return call("limit.reset", in)
		}
		if err != nil {
			return err
		}
		if in.All {
			return usagef("limit reset: name one account or give --all")
		}
		in.Account = id
		return call("limit.reset", in)
	case "trust revoke-key":
		kid, err := parse(fs, rest, true)
		if err != nil {
			return err
		}
		return call("trust.revoke-key", kidArgs{Kid: kid})
	}
	return usagef("unknown command %q\n\n%s", name, usage)
}

// call runs a command and prints its result: a message as a line, anything else as JSON.
func (e *env) call(ctx context.Context, dir, cmd string, args any) error {
	resp, err := execute(ctx, dir, e.opts, cmd, args)
	if err != nil {
		return err
	}
	return e.print(resp)
}

// printCeiling prints the ceiling as `ceiling apply` reads it, and the notice beside it.
func (e *env) printCeiling(resp controlResponse) (err error) {
	if !resp.OK {
		return e.print(resp)
	}
	var shown ceilingShownJSON
	if err := json.Unmarshal(resp.Result, &shown); err != nil {
		return err
	}
	if shown.Notice != "" {
		_, _ = fmt.Fprintln(e.stderr, shown.Notice)
	}
	if resp.Result, err = json.Marshal(shown.Ceiling); err != nil {
		return err
	}
	return e.print(resp)
}

func (e *env) print(resp controlResponse) error {
	if !resp.OK {
		return refusedError(resp)
	}
	var msg string
	if json.Unmarshal(resp.Result, &msg) == nil {
		_, _ = fmt.Fprintln(e.stdout, msg)
		return nil
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, resp.Result, "", "  "); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(e.stdout, buf.String())
	return nil
}

// atLeast reads a setting that is a whole number of units from low up, and returns it times unit; 0 when it is unset.
func atLeast(v string, low, unit int64, name string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < low || n > math.MaxInt64/unit {
		return 0, usagef("%s is a whole number, at least %d", name, low)
	}
	return n * unit, nil
}
