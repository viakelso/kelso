package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// The shared harness of the tests in this package:
//
//	env := Shared(t)               // the package's installation, started once; tests must leave it usable
//	env := New(t, Options{})       // a fresh installation for a test that breaks things (revocation, faults)
//	app := env.App(t, "app") // a registered, consented app (conformance/e2e/exampleapp)
//	svc := Services()              // the ten services: connection, watch kind, scripted change, expected event
//	env.Change(svc[i], n)          // script a change at the service fake, at the clock's now
//
// The fakes' script clock follows wall time (Env.followClock): the broker runs on wall time and computes its
// since values from it, so a scripted change must carry a timestamp of now to be read. The latency probe, which
// measures on the fake clock, stops the follower (Env.HoldClock) and moves the clock itself.

// bins are the binaries TestMain built.
var bins stack.Bins

// repoRoot is the repository root, relative to this package.
var repoRoot = filepath.Join("..", "..", "..")

// shared is the package's installation (Shared), closed by TestMain.
var shared struct {
	once sync.Once
	env  *Env
	err  error
}

// The package's tests spend their time waiting on the processes under test and on wall-clock cadences (a source's
// poll interval, a Retry-After), not on the CPU, so -parallel's default (GOMAXPROCS) would leave a slow test waiting
// for a slot behind the others. Without -parallel the package runs twice that many at once, at most maxParallel:
// every parallel test starts at once on 8 CPUs, and a smaller machine (and its Postgres's connections) isn't asked
// for more installations than it can run.
const maxParallel = 16

// TestMain builds the binaries once for every test. With -race they are built with the race detector too, so a
// data race in a process under test fails the run (Env.problems).
func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	raiseParallel()
	dir, err := os.MkdirTemp("", "kelso-e2e-apps-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := func() int {
		defer func() { _ = os.RemoveAll(dir) }()
		abs, err := filepath.Abs(repoRoot)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		repoRoot = abs
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if bins, err = stack.Build(ctx, stack.BuildOptions{Root: abs, Dir: dir, Race: raceEnabled, Log: os.Stderr}); err != nil {
			fmt.Fprintf(os.Stderr, "e2e/apps: %v\n", err)
			return 1
		}
		defer func() {
			if shared.env != nil {
				shared.env.close()
			}
		}()
		return m.Run()
	}()
	os.Exit(code)
}

// raiseParallel sets -parallel to twice GOMAXPROCS, at most maxParallel, when it wasn't given and is lower.
func raiseParallel() {
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.parallel" })
	want := min(2*runtime.GOMAXPROCS(0), maxParallel)
	if f := flag.Lookup("test.parallel"); f != nil && !given {
		if n, err := strconv.Atoi(f.Value.String()); err == nil && n < want {
			_ = f.Value.Set(strconv.Itoa(want))
		}
	}
}

// Options configure an installation.
type Options struct {
	// Preset is every connection's policy preset (default trusted-writes: reads and low-risk writes run, outward
	// writes ask).
	Preset string
	// SlackStream puts the app-level token in the slack connection's stream slot. Without it the slack sources are
	// polled at their cap. Off by default: the broker's identity probe runs for every slot and the app-level token
	// is another account than the bot's (account_mismatch).
	SlackStream bool
	// WatchClock makes the broker's watch scheduler and stream host follow the fakes' script clock
	// (KELSO_E2E_WATCH_CLOCK, the kelso_e2e broker hook): with HoldClock, its timers fire only on Advance.
	// Shared turns it on.
	WatchClock bool
	// RateGroups overrides rate group bursts at the broker (KELSO_E2E_RATE_GROUPS, the kelso_e2e broker hook,
	// broker/cmd/kelso-broker/e2e_rategroups.go): <connector>/<group>=<burst>, comma separated.
	RateGroups string
}

// Env is one installation: the dev stack (Postgres schema, fakes, gateway, a broker, a connection per connector
// and the owner signed in with a virtual passkey), the notion connection the stack doesn't make, and the clock
// follower.
type Env struct {
	S  *stack.Stack
	HC *http.Client // trusts the stack's CA
	// Conns are the connections by label: each connector's own by its id (github, slack, google, jira, gitlab,
	// linear, mattermost, telegram, notion), and slack-user, the test user's own Slack token.
	Conns map[string]stack.Connection

	log       bytes.Buffer // stack.Start's progress (written by Start only)
	stopClock chan struct{}
	clockDone chan struct{}
	clockMu   sync.Mutex // serialises clock moves of the follower and the tests
	held      bool

	mu   sync.Mutex
	apps int
	// passkey serialises the owner's passkey confirmations (consent, approvals, device login): the test passkey
	// numbers its assertions as it signs them, and the gateway refuses one whose counter isn't above the last it
	// verified, so two confirmations in flight at once can refuse the one signed first.
	passkey sync.Mutex
}

// Shared returns the package's installation, starting it on first use. Tests that use it must leave it usable:
// their own app, subscriptions and watches, no restarts and no lasting faults.
func Shared(t *testing.T) *Env {
	t.Helper()
	skipShort(t)
	shared.once.Do(func() { shared.env, shared.err = start(Options{WatchClock: true}) })
	if shared.err != nil {
		t.Fatalf("the shared installation: %v", shared.err)
	}
	t.Cleanup(func() { shared.env.check(t) })
	return shared.env
}

// New starts a fresh installation for t, closed when t ends.
func New(t *testing.T, o Options) *Env {
	t.Helper()
	skipShort(t)
	e, err := start(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.check(t)
		e.close()
	})
	return e
}

func skipShort(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("end-to-end: builds and runs the binaries")
	}
}

func start(o Options) (*Env, error) {
	dsn := os.Getenv(testkit.EnvPG)
	if dsn == "" {
		return nil, fmt.Errorf("%s not set: run `make pg-up` and export %s=$(scripts/pg.sh url)", testkit.EnvPG, testkit.EnvPG)
	}
	dir, err := os.MkdirTemp("", "kelso-e2e-apps-")
	if err != nil {
		return nil, err
	}
	e := &Env{Conns: map[string]stack.Connection{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	e.S, err = stack.Start(ctx, stack.Config{Root: repoRoot, Dir: dir, Bins: bins, DatabaseURL: dsn, Preset: o.Preset,
		Log: &e.log})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start: %w\n%s", err, e.log.String())
	}
	// No overall timeout: it would cut SSE streams and long-polls; every request is bounded by its context.
	e.HC = stack.NewHTTPClient(e.S.CA.Pool, nil, nil)
	e.HC.Timeout = 0
	// By label: a connector's own connection is labelled with its id (slack is the bot); another connection of the
	// same connector has its own label (slack-user, the test user's token).
	for _, c := range e.S.Conns {
		e.Conns[c.Label] = c
	}
	preset := o.Preset
	if preset == "" {
		preset = "trusted-writes"
	}
	if err := e.connectNotion(ctx, preset); err != nil {
		e.S.Close()
		return nil, err
	}
	// The suite checks the taint gate (taint_test.go), which acts only where the protection against steering is on;
	// it is off by default (design 30).
	if _, err := e.S.SetSteering("ask"); err != nil {
		e.S.Close()
		return nil, fmt.Errorf("protection against steering: %w", err)
	}
	if o.SlackStream {
		if err := e.SetCredential(ctx, "slack", "stream", fakes.SlackAppToken); err != nil {
			e.S.Close()
			return nil, err
		}
	}
	e.followClock()
	if o.RateGroups != "" {
		env := e.S.Admin.Env
		e.S.Admin.Env = func(home string) []string { return append(env(home), rateGroupsEnv+"="+o.RateGroups) }
		if !o.WatchClock { // watchClock restarts the broker too
			if err := e.S.RestartBroker(); err != nil {
				e.close()
				return nil, err
			}
		}
	}
	if o.WatchClock {
		if err := e.watchClock(); err != nil {
			e.close()
			return nil, err
		}
	}
	return e, nil
}

// connectNotion adds the notion connection, which the dev stack doesn't make.
func (e *Env) connectNotion(ctx context.Context, preset string) error {
	c, err := e.S.Admin.AddAtBroker(ctx, e.S.Broker, "notion", "notion", preset, nil, "", fakes.NotionToken)
	if err != nil {
		return fmt.Errorf("connect notion: %w", err)
	}
	c.Connector = "notion"
	e.Conns["notion"] = c
	return nil
}

// watchClock restarts the broker with KELSO_E2E_WATCH_CLOCK pointing at the control's clock.
func (e *Env) watchClock() error {
	env, clk := e.S.Admin.Env, e.S.Control+"/clock"
	e.S.Admin.Env = func(home string) []string { return append(env(home), "KELSO_E2E_WATCH_CLOCK="+clk) }
	return e.S.RestartBroker()
}

// SetCredential puts a credential in a connection's slot at the broker host, as its local operator would (the
// secret goes on stdin).
func (e *Env) SetCredential(ctx context.Context, connector, slot, secret string) error {
	c, ok := e.Conns[connector]
	if !ok {
		return fmt.Errorf("no %s connection", connector)
	}
	_, err := e.S.Broker.Cmd(ctx, secret, "credential", "set", "--connection", c.ID, "--slot", slot)
	return err
}

// followClock moves the fakes' script clock to wall time every 100 ms and applies the changes that came due.
func (e *Env) followClock() {
	e.stopClock, e.clockDone = make(chan struct{}), make(chan struct{})
	e.syncClock()
	go func() {
		defer close(e.clockDone)
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-e.stopClock:
				return
			case <-tk.C:
				e.syncClock()
			}
		}
	}()
}

func (e *Env) syncClock() {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	if e.held {
		return
	}
	if d := time.Until(e.S.Fakes.Clock.Now()); d < 0 {
		e.advance(-d)
	}
}

// advance moves the clock by d and ticks every script (the stack's control services and notion). clockMu is held.
func (e *Env) advance(d time.Duration) {
	e.S.AdvanceClock(d)
	e.S.Fakes.Notion.Script.Tick()
}

// Now is the fakes' script clock.
func (e *Env) Now() time.Time { return e.S.Fakes.Clock.Now() }

// HoldClock stops the follower until the returned release: the test moves the clock itself with Advance (the
// latency probe measures on it). The clock never goes back, so after a hold it runs ahead of wall time until wall
// time catches up.
func (e *Env) HoldClock() (release func()) {
	e.clockMu.Lock()
	e.held = true
	e.clockMu.Unlock()
	return func() {
		e.clockMu.Lock()
		e.held = false
		e.clockMu.Unlock()
	}
}

// Advance moves the fakes' clock by d and applies the changes that came due.
func (e *Env) Advance(d time.Duration) {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	e.advance(d)
}

// check fails t for processes that raced or printed a secret, and logs their output when t failed.
func (e *Env) check(t *testing.T) {
	t.Helper()
	for _, p := range e.S.Problems() {
		t.Error(p)
	}
	if t.Failed() {
		for _, p := range e.S.Procs() {
			t.Logf("--- %s:\n%s", p.Name, stack.Tail(p.Out.String(), 12000))
		}
	}
}

func (e *Env) close() {
	if e.stopClock != nil {
		close(e.stopClock)
		<-e.clockDone
	}
	e.S.Close()
}

// AppOptions configure an example app's registration.
type AppOptions struct {
	Automation string   // interactive (default) or automated
	Floor      string   // mint_taint_floor (default none)
	Scopes     []string // default exampleapp.Scopes
	// Untick leaves connections (connector ids) out at consent.
	Untick []string
}

// App registers an example app as the admin would (from its JWKS, through the host command), and signs the owner
// in to it on the consent page.
func (e *Env) App(t *testing.T, name string, o AppOptions) *exampleapp.App {
	t.Helper()
	ctx := context.Background()
	b, err := exampleapp.New(e.S.Origin, e.HC)
	if err != nil {
		t.Fatal(err)
	}
	if o.Automation == "" {
		o.Automation = "interactive"
	}
	if o.Scopes == nil {
		o.Scopes = exampleapp.Scopes
	}
	if o.Floor == "" && slices.Contains(o.Scopes, "agents:mint") {
		o.Floor = "none"
	}
	e.mu.Lock()
	e.apps++
	name = fmt.Sprintf("%s %d", name, e.apps)
	e.mu.Unlock()
	reg, err := e.S.RegisterApp(ctx, stack.AppSpec{Name: name, RedirectURIs: []string{exampleapp.RedirectURI},
		JWKS: b.JWKS(), Scopes: o.Scopes, Automation: o.Automation, MintTaintFloor: o.Floor})
	if err != nil {
		t.Fatal(err)
	}
	b.SetClientID(reg.ClientID)
	var untick []string
	for _, c := range o.Untick {
		untick = append(untick, e.Conns[c].ID)
	}
	if err := b.SignIn(ctx, strings.Join(o.Scopes, " "), func(u string) (string, error) {
		e.passkey.Lock()
		defer e.passkey.Unlock()
		return e.S.Consent(u, "allow", untick)
	}); err != nil {
		t.Fatalf("app %q: sign in: %v", name, err)
	}
	return b
}

// Approve decides an approval on the approval page as the owner (a passkey statement), one confirmation at a time.
func (e *Env) Approve(id, op, verdict string) error {
	e.passkey.Lock()
	defer e.passkey.Unlock()
	return e.S.Owner.Approve(id, op, verdict)
}

// AuditTail returns the last n audit entries as JSON lines, read through the owner's session (for failures).
func (e *Env) AuditTail(n int) []string {
	var all []string
	for since := 0; ; {
		r, err := e.S.Owner.Call(stack.Request{Method: "GET", Route: "/v1/audit/entries",
			Query: url.Values{"since_seq": {strconv.Itoa(since)}, "limit": {"500"}}})
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err != nil || r.Status != http.StatusOK || r.Decode(&page) != nil || len(page.Items) == 0 {
			break
		}
		for _, it := range page.Items {
			all = append(all, string(it))
		}
		var last struct {
			Seq int `json:"seq"`
		}
		_ = json.Unmarshal(page.Items[len(page.Items)-1], &last)
		since = last.Seq
	}
	return all[max(0, len(all)-n):]
}
