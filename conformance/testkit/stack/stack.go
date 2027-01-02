package stack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
)

// Default ports of the dev stack, on 127.0.0.1. They are fixed so an app's test configuration can name them.
const (
	DefaultGatewayPort = 4902 // the gateway's API, web admin and the broker tunnel (https://localhost:4902)
	DefaultFrontPort   = 4904 // every service fake (front of conformance/fakes)
	DefaultControlPort = 4915 // the HTTP control (http://127.0.0.1:4915)
)

// CheckpointInterval is how often the stack's gateway checkpoints its audit log (the release default is a minute):
// kelso audit reconcile compares only what a checkpoint covers. Five seconds keeps the verifier's schedule grace
// (twice the interval) well above a slow -race gateway's checkpoint delay.
const CheckpointInterval = 5 * time.Second

// checkpointEnv is the gateway's end-to-end hook variable (gateway/cmd/kelso-gateway/e2e_hook.go).
const checkpointEnv = "KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL"

// ProviderRules is the environment that keeps the services' own rules (a manifest's provider_rules) from beginning, for the
// gateway and the broker. The tests here use a service as agents by its API, whatever day they run on; the rules have tests
// of their own.
const ProviderRules = "KELSO_E2E_PROVIDER_RULES_FROM=2200-01-01T00:00:00Z"

// Config configures a dev stack.
type Config struct {
	Root string // the repository root (migrations)
	Dir  string // the stack's state directory; created, and removed by Close
	Bins Bins
	// DeletionInterval shortens scheduling only in the test gateway, without changing deadlines or confirmations. Zero leaves it as released.
	DeletionInterval time.Duration
	DatabaseURL      string // the admin DSN of a Postgres the stack may create a schema in (KELSO_TEST_PG)

	// Listen addresses, loopback only; port 0 picks a free port.
	GatewayAddr, FrontAddr, ControlAddr string

	// Preset is the policy preset of every connection (default trusted-writes: reads and low-risk writes are
	// allowed, outward writes ask for approval).
	Preset string
	// Connectors limits the connections the stack makes (default every connector with a fake: DevConnectors).
	Connectors []string
	// PolicyRules are admin rules (a YAML or JSON list in the policy document's rule format, ReadPolicyRules) added
	// to the workspace's policy after the connections (AddPolicyRules), for explicit ops no preset allows.
	PolicyRules []byte
	// Apps are registered after the connections.
	Apps []AppSpec

	// DevClock puts the stack on one clock: the fakes' script clock follows wall time (never back; the control's
	// /clock/advance moves it ahead, and it stays ahead until wall time catches up), and the broker's watch
	// scheduler and stream host follow the control's /clock (KELSO_E2E_WATCH_CLOCK). A poll's since values then
	// come from the clock the fakes stamp their items with (GitLab's updated_after missed every scripted change
	// while the broker ran on wall time and the fakes in January 2026), and an advance makes the polls that came
	// due run at once. kelso-dev turns it on; the e2e harness (conformance/e2e/apps) runs its own.
	DevClock bool

	// Log receives progress lines and, with Echo, every process's output (prefixed with its name).
	Log  io.Writer
	Echo bool
}

// Stack is a running dev stack: Postgres schema, the fakes behind front, a gateway, a broker joined to it, the
// owner signed in with a virtual passkey, a connection per connector, the registered apps and the HTTP control.
type Stack struct {
	cfg Config

	CA      *CA
	CAFile  string
	DB      *testkit.DB
	Fakes   *fakes.Env
	Front   *Front
	Origin  string // https://localhost:port
	GID     string
	Owner   *Browser
	Admin   *Admin
	Broker  *BrokerHost
	Gateway *Proc
	Control string // http://127.0.0.1:port
	Conns   []Connection
	// Apps are the registered apps (RegisterApp appends to it under appsMu; read it through Info while other
	// goroutines may register).
	Apps      []RegisteredApp
	OwnerInfo map[string]any

	gwEnv   []string
	ctrl    *http.Server
	closeDB func()

	mu    sync.Mutex
	procs []*Proc
	// appsMu guards Apps and jwksSeq, the number of the next inline JWKS file: concurrent registrations each get
	// their own file and their own entry.
	appsMu  sync.Mutex
	jwksSeq int
	// restart serialises the control's restarts: two at once would stop a process the other just started.
	restart sync.Mutex
	// clockMu serialises moves of the fakes' clock (AdvanceClock); stopClock ends the DevClock follower and
	// clockDone says it has.
	clockMu              sync.Mutex
	stopClock, clockDone chan struct{}
}

// Start brings the stack up. On an error everything started so far is stopped.
func Start(ctx context.Context, cfg Config) (s *Stack, err error) {
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	if cfg.Preset == "" {
		cfg.Preset = "trusted-writes"
	}
	for _, a := range []*string{&cfg.GatewayAddr, &cfg.FrontAddr, &cfg.ControlAddr} {
		if *a == "" {
			*a = "127.0.0.1:0"
		}
		if !isLoopbackAddr(*a) {
			return nil, fmt.Errorf("stack: %s is not a loopback address", *a)
		}
	}
	s = &Stack{cfg: cfg}
	defer func() {
		if err != nil {
			s.Close()
			s = nil
		}
	}()
	step := func(f string, a ...any) { _, _ = fmt.Fprintf(cfg.Log, "kelso-dev: "+f+"\n", a...) }

	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return s, err
	}
	if s.CA, err = NewCA(); err != nil {
		return s, err
	}
	if s.CAFile, err = s.file("ca.pem", s.CA.PEM); err != nil {
		return s, err
	}
	step("Postgres: a fresh schema with the gateway's migrations")
	s.DB, s.closeDB, err = testkit.OpenDB(ctx, cfg.DatabaseURL, "kelso_dev", os.DirFS(filepath.Join(cfg.Root, "gateway", "internal", "store", "migrations")))
	if err != nil {
		return s, err
	}
	step("fakes: every service on one TLS listener")
	if s.Fakes, err = fakes.StartStandalone(); err != nil {
		return s, err
	}
	if s.Front, err = StartFront(s.CA, s.Fakes, cfg.FrontAddr); err != nil {
		return s, fmt.Errorf("front on %s: %w", cfg.FrontAddr, err)
	}
	if err := s.startGateway(ctx, step); err != nil {
		return s, err
	}
	step("broker: join with the SAS check, then run")
	s.Admin = &Admin{Owner: s.Owner, GID: s.GID, Env: s.BaseEnv, Start: s.start}
	if s.Broker, err = s.Admin.JoinBroker(filepath.Join(cfg.Dir, "broker"), cfg.Bins.Broker, s.Front.ServicesEnv()); err != nil {
		return s, err
	}
	if err := s.connect(ctx, step); err != nil {
		return s, err
	}
	if len(cfg.PolicyRules) > 0 {
		v, err := s.AddPolicyRules(cfg.PolicyRules)
		if err != nil {
			return s, fmt.Errorf("policy rules: %w", err)
		}
		step("policy: admin rules added, version %d active", v)
	}
	for _, a := range cfg.Apps {
		step("app %q: registered from its JWKS", a.Name)
		if _, err := s.RegisterApp(ctx, a); err != nil {
			return s, err
		}
	}
	if err := s.startControl(); err != nil {
		return s, err
	}
	if cfg.DevClock {
		step("clock: the fakes follow wall time, the broker's watches follow the control's clock")
		s.followClock()
		env, clk := s.Admin.Env, s.Control+"/clock"
		s.Admin.Env = func(home string) []string { return append(env(home), "KELSO_E2E_WATCH_CLOCK="+clk) }
		if err := s.RestartBroker(); err != nil {
			return s, fmt.Errorf("broker on the dev clock: %w", err)
		}
	}
	step("ready: gateway %s, control %s", s.Origin, s.Control)
	return s, nil
}

// file writes a 0600 file in the stack's directory.
func (s *Stack) file(name string, b []byte) (string, error) {
	p := filepath.Join(s.cfg.Dir, name)
	return p, os.WriteFile(p, b, 0o600)
}

// BaseEnv is the environment of every process: no proxy, the stack's CA as the system roots, a private HOME.
func (s *Stack) BaseEnv(home string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"SSL_CERT_FILE=" + s.CAFile,
		"SSL_CERT_DIR=" + filepath.Join(s.cfg.Dir, "no-cert-dir"),
		"TZ=UTC",
		"GORACE=halt_on_error=1",
		ProviderRules,
	}
}

func (s *Stack) start(name string, env []string, bin string, args ...string) (*Proc, error) {
	var echo io.Writer
	if s.cfg.Echo {
		echo = s.cfg.Log
	}
	p, err := StartProc(name, env, nil, echo, bin, args...)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.procs = append(s.procs, p)
	s.mu.Unlock()
	return p, nil
}

// initResult is what kelso-gateway init --json prints that the stack uses.
type initResult struct {
	GatewayIdentity string `json:"gateway_identity"`
	EnrolCode       string `json:"enrol_code"`
}

// reserveAddr resolves port 0 to a free port, held until release (testkit.ReserveAddr), since the gateway's origin
// must name its port before it listens: init takes it seconds before serve binds it, and an outgoing connection that
// took the port as its own meanwhile made serve fail with "address already in use".
func reserveAddr(addr string) (string, func(), error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, err
	}
	if port != "0" {
		return addr, func() {}, nil
	}
	return testkit.ReserveAddr(host)
}

func (s *Stack) startGateway(ctx context.Context, step func(string, ...any)) error {
	listen, release, err := reserveAddr(s.cfg.GatewayAddr)
	if err != nil {
		return err
	}
	defer release()
	_, port, _ := net.SplitHostPort(listen)
	s.Origin = "https://localhost:" + port
	cert, key, err := s.CA.IssuePEM("localhost", "127.0.0.1")
	if err != nil {
		return err
	}
	certFile, err := s.file("gateway.crt", cert)
	if err != nil {
		return err
	}
	keyFile, err := s.file("gateway.key", key)
	if err != nil {
		return err
	}
	s.gwEnv = append(s.BaseEnv(s.cfg.Dir),
		"KELSO_STATE_DIR="+filepath.Join(s.cfg.Dir, "gateway"),
		"KELSO_DATABASE_URL="+s.DB.AppDSN,
		"KELSO_IDENTITY_DATABASE_URL="+s.DB.IdentityDSN,
		"KELSO_TLS_CERT="+certFile,
		"KELSO_TLS_KEY="+keyFile,
		"KELSO_LISTEN="+listen,
		// The gateway's end-to-end hook (Bins): a checkpoint every CheckpointInterval, not every minute.
		checkpointEnv+"="+CheckpointInterval.String(),
		// The longest web sessions the gateway allows; the owner's browser signs in again when one ends anyway.
		"KELSO_WEB_SESSION_IDLE=8h",
		"KELSO_WEB_SESSION_LIFETIME=72h",
	)
	step("gateway: init and serve on %s", s.Origin)
	if s.cfg.DeletionInterval != 0 {
		s.gwEnv = append(s.gwEnv, "KELSO_E2E_DELETION_INTERVAL="+s.cfg.DeletionInterval.String())
	}
	r := Run(ctx, s.gwEnv, "", s.cfg.Bins.Gateway, "init", "--json", "--origin", s.Origin, "--owner-handle", "owner")
	if r.Err != nil {
		return fmt.Errorf("kelso-gateway init: %w\n%s%s", r.Err, r.Stdout, Tail(r.Stderr, 4000))
	}
	var ir initResult
	if err := json.Unmarshal([]byte(r.Stdout), &ir); err != nil || ir.GatewayIdentity == "" || ir.EnrolCode == "" {
		return errors.New("kelso-gateway init printed no identity or enrol code")
	}
	s.GID = ir.GatewayIdentity
	release() // serve binds it now
	if s.Gateway, err = s.start("kelso-gateway serve", s.gwEnv, s.cfg.Bins.Gateway, "serve"); err != nil {
		return err
	}
	hc := NewHTTPClient(s.CA.Pool, nil, nil)
	err = WaitFor("the gateway", 60*time.Second, func() (bool, error) {
		select {
		case <-s.Gateway.Done:
			return false, fmt.Errorf("gateway exited: %w\n%s", s.Gateway.Err, Tail(s.Gateway.Out.String(), 4000))
		default:
		}
		res, err := hc.Get(s.Origin + "/.well-known/kelso") //nolint:noctx // bounded by the client's timeout
		if err != nil {
			return false, nil //nolint:nilerr // not up yet
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK, nil
	})
	if err != nil {
		return err
	}
	step("owner: enrol a virtual passkey with the enrol code, then sign in")
	if s.Owner, err = NewBrowser(s.Origin, s.CA.Pool, s.Front.Hosts()); err != nil {
		return err
	}
	s.Owner.Resign = true
	if _, err := s.Owner.Enrol(ir.EnrolCode); err != nil {
		return fmt.Errorf("enrol the owner: %w", err)
	}
	if s.OwnerInfo, err = s.Owner.SignIn(); err != nil {
		return fmt.Errorf("sign the owner in: %w", err)
	}
	return nil
}

// DevConnector is a connection the stack makes: its connector, its label (the connector id when empty) and the
// fake's credential.
type DevConnector struct {
	ID     string
	Label  string
	Config map[string]string
	Secret string
	// Person marks a person's token: shared, it needs the workspace's shared_person_accounts setting.
	Person bool
}

// label is the connection's label.
func (d DevConnector) label() string {
	if d.Label != "" {
		return d.Label
	}
	return d.ID
}

// DevConnectors are every connector with a fake, each with a token credential of the fake's test account. Slack
// has two: the bot (label slack) and the test user's own view (label slack-user, a user token with the oauth_user
// scopes), for direct messages, search, reactions and read state, which a bot token can't reach.
func DevConnectors() []DevConnector {
	return []DevConnector{
		{ID: "github", Secret: fakes.GitHubToken},
		{ID: "slack", Secret: fakes.SlackBotToken},
		{ID: "slack", Label: "slack-user", Secret: fakes.SlackUserViewToken, Person: true},
		{ID: "google", Secret: fakes.GoogleToken},
		{ID: "atlassian", Config: map[string]string{"host": fakes.HostAtlassianCloud}, Secret: fakes.JiraCloudCredential},
		{ID: "gitlab", Config: map[string]string{"host": fakes.HostGitLab}, Secret: fakes.GitLabToken},
		{ID: "linear", Secret: fakes.LinearAPIKey},
		{ID: "mattermost", Config: map[string]string{"host": fakes.HostMattermost}, Secret: fakes.MattermostToken, Person: true},
		{ID: "telegram", Secret: fakes.TelegramBotToken},
	}
}

func (s *Stack) connect(ctx context.Context, step func(string, ...any)) error {
	allowed := false
	for _, dc := range DevConnectors() {
		if len(s.cfg.Connectors) > 0 && !slices.Contains(s.cfg.Connectors, dc.ID) {
			continue
		}
		if dc.Person && !allowed {
			// The dev stack shares the test user's own view with its agents, which the workspace refuses by default
			// (person_token_shared): allow it, as a team running a user account as a shared one would.
			step("workspace setting: shared person accounts allowed, for %s", dc.label())
			if err := s.Admin.AllowSharedPersonAccounts(); err != nil {
				return fmt.Errorf("allow shared person accounts: %w", err)
			}
			allowed = true
		}
		step("connection %s: token on the broker host, read_write ceiling, adopted with %s", dc.label(), s.cfg.Preset)
		c, err := s.Admin.AddAtBroker(ctx, s.Broker, dc.ID, dc.label(), s.cfg.Preset, dc.Config, "", dc.Secret)
		if err != nil {
			return fmt.Errorf("connect %s: %w", dc.label(), err)
		}
		c.Connector = dc.ID
		s.Conns = append(s.Conns, c)
	}
	for _, want := range s.cfg.Connectors {
		if !slices.ContainsFunc(DevConnectors(), func(d DevConnector) bool { return d.ID == want }) {
			return fmt.Errorf("no fake for connector %q", want)
		}
	}
	return nil
}

// Close stops every process, the control, front and the fakes, drops the schema and removes the state directory.
func (s *Stack) Close() {
	if s.stopClock != nil {
		close(s.stopClock)
		<-s.clockDone
		s.stopClock = nil
	}
	if s.ctrl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.ctrl.Shutdown(ctx)
		cancel()
	}
	s.mu.Lock()
	ps := slices.Clone(s.procs)
	s.mu.Unlock()
	for i := len(ps) - 1; i >= 0; i-- {
		ps[i].Stop(15 * time.Second)
	}
	if s.Front != nil {
		s.Front.Close()
	}
	if s.Fakes != nil {
		s.Fakes.Close()
	}
	if s.closeDB != nil {
		s.closeDB()
	}
	if s.cfg.Dir != "" {
		_ = os.RemoveAll(s.cfg.Dir)
	}
}

// Procs returns the processes the stack started.
func (s *Stack) Procs() []*Proc {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.procs)
}

// Problems lists processes that raced or printed a secret.
func (s *Stack) Problems() []string {
	var out []string
	for _, p := range s.Procs() {
		if p.Raced() {
			out = append(out, p.Name+": data race")
		}
		if p.Leaked() {
			out = append(out, p.Name+": printed a secret (a canary)")
		}
	}
	return out
}

// Info is what the stack tells an app: where everything is (GET /status on the control, and kelso-dev's
// --info-file).
type Info struct {
	Gateway     string           `json:"gateway"`    // the issuer and API origin
	Control     string           `json:"control"`    // the HTTP control
	CAFile      string           `json:"ca_file"`    // PEM of the CA that issued the gateway's certificate
	GatewayID   string           `json:"gateway_id"` // kelso-gw:…
	Owner       string           `json:"owner"`      // the owner's principal id
	Connections []InfoConnection `json:"connections"`
	Apps        []RegisteredApp  `json:"apps"`
	Clock       time.Time        `json:"clock"` // the fakes' script clock
	Processes   []InfoProcess    `json:"processes"`
}

// InfoProcess is one process the stack started, and whether it still runs.
type InfoProcess struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
}

// InfoConnection is one connection.
type InfoConnection struct {
	ID        string `json:"id"`
	Connector string `json:"connector"`
	Label     string `json:"label"`
	Account   string `json:"account"`
}

// Info returns the stack's Info.
func (s *Stack) Info() Info {
	s.appsMu.Lock()
	apps := slices.Clone(s.Apps)
	s.appsMu.Unlock()
	in := Info{Gateway: s.Origin, Control: s.Control, CAFile: s.CAFile, GatewayID: s.GID, Apps: apps,
		Clock: s.Fakes.Clock.Now(), Connections: []InfoConnection{}}
	if id, ok := s.OwnerInfo["principal"].(string); ok {
		in.Owner = id
	}
	if in.Apps == nil {
		in.Apps = []RegisteredApp{}
	}
	for _, c := range s.Conns {
		ic := InfoConnection{ID: c.ID, Connector: c.Connector, Label: c.Label}
		if c.AccountID != nil {
			ic.Account = *c.AccountID
		}
		in.Connections = append(in.Connections, ic)
	}
	// A restarted process is listed once, as its latest run.
	in.Processes = []InfoProcess{}
	at := map[string]int{}
	for _, p := range s.Procs() {
		running := true
		select {
		case <-p.Done:
			running = false
		default:
		}
		if i, ok := at[p.Name]; ok {
			in.Processes[i].Running = running
			continue
		}
		at[p.Name] = len(in.Processes)
		in.Processes = append(in.Processes, InfoProcess{Name: p.Name, Running: running})
	}
	return in
}

// WriteInfo writes Info as JSON to path (0600).
func (s *Stack) WriteInfo(path string) error {
	b, err := json.MarshalIndent(s.Info(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// connectionByRef finds a connection by id, label or connector id.
func (s *Stack) connectionByRef(ref string) (Connection, bool) {
	for _, c := range s.Conns {
		if c.ID == ref || c.Label == ref || c.Connector == ref {
			return c, true
		}
	}
	return Connection{}, false
}

var errNoConnection = errors.New("no such connection")

func refsToIDs(s *Stack, refs []string) ([]string, error) {
	var out []string
	for _, r := range refs {
		c, ok := s.connectionByRef(strings.TrimSpace(r))
		if !ok {
			return nil, fmt.Errorf("%w: %q", errNoConnection, r)
		}
		out = append(out, c.ID)
	}
	return out, nil
}
