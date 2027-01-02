package e2e

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/audittamper"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// mustCA returns a new e2e certificate authority (testkit/stack): it issues the gateway's TLS certificate and front's.
func mustCA(t testing.TB) *stack.CA {
	t.Helper()
	ca, err := stack.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// world is one installation: Postgres, the fakes and front, a gateway, brokers and CLI homes.
type world struct {
	t       *testing.T
	dir     string
	ca      *stack.CA
	roots   *x509.CertPool
	caFile  string // PEM of the e2e CA, as SSL_CERT_FILE for the processes
	db      *testkit.DB
	fakes   *fakes.Env
	front   *stack.Front
	origin  string // https://localhost:port
	listen  string // 127.0.0.1:port
	gwState string
	gwEnv   []string
	gateway *proc
	gid     string   // kelso-gw:…
	enrol   string   // the enrol code init printed
	owner   *browser // the owner's signed-in browser, once there is one (dumpAudit on failure)
	// services are host=ip:port pairs the brokers reach besides front's (KELSO_E2E_SERVICES): servers that are not
	// HTTP, such as the mail test's IMAP and submission servers. Set before a broker joins.
	services []string
	// browserHosts are host=ip:port pairs the browsers dial besides front's: a provider in a container, published on
	// loopback under the name its network gives it.
	browserHosts map[string]string

	// releasePort lets go of listen's port, which the world holds until a gateway is about to bind it: init or an
	// installer runs for seconds in between, and another process could take a port that is only picked.
	releasePort func()

	mu    sync.Mutex
	procs []*proc
}

// migrationsDir is the gateway's migrations, applied by testkit like every other database test.
var migrationsDir = filepath.Join(repoRoot, "gateway", "internal", "store", "migrations")

func newWorld(t *testing.T) *world {
	t.Helper()
	if testing.Short() {
		t.Skip("end-to-end: builds and runs the binaries")
	}
	w := &world{t: t, dir: t.TempDir()}
	w.ca = mustCA(t)
	w.roots = w.ca.Pool
	w.caFile = w.file("ca.pem", w.ca.PEM)
	w.db = testkit.NewDB(t, os.DirFS(migrationsDir))
	w.fakes = fakes.Start(t)
	fr, err := stack.StartFront(w.ca, w.fakes, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fr.Close)
	w.front = fr
	listen, release, err := testkit.ReserveAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	w.listen, w.releasePort = listen, release
	w.origin = "https://localhost:" + listen[strings.LastIndex(listen, ":")+1:]
	w.gwState = filepath.Join(w.dir, "gateway")
	cert, key, err := w.ca.IssuePEM("localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	w.gwEnv = []string{
		"KELSO_STATE_DIR=" + w.gwState,
		"KELSO_DATABASE_URL=" + w.db.AppDSN,
		"KELSO_IDENTITY_DATABASE_URL=" + w.db.IdentityDSN,
		"KELSO_TLS_CERT=" + w.file("gw.crt", cert),
		"KELSO_TLS_KEY=" + w.file("gw.key", key),
		"KELSO_LISTEN=" + w.listen,
		// The gateway's end-to-end hook (stack.Bins): reconcile compares only what a checkpoint covers.
		"KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL=" + stack.CheckpointInterval.String(),
	}
	t.Cleanup(w.stopAll)
	t.Cleanup(w.checkOutputs)
	t.Cleanup(w.checkEntries)
	t.Cleanup(func() {
		if t.Failed() {
			w.dumpAudit(8)
		}
	})
	return w
}

// file writes a 0600 file in the world's directory.
func (w *world) file(name string, b []byte) string {
	p := filepath.Join(w.dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // G703: a file in the test's own temporary directory
		w.t.Fatal(err)
	}
	return p
}

// baseEnv is the environment every process gets: no proxy, the e2e CA as the system roots, a private HOME.
func (w *world) baseEnv(home string) []string {
	return []string{
		"PATH=" + filepath.Join(w.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + home,
		"SSL_CERT_FILE=" + w.caFile,
		"SSL_CERT_DIR=" + filepath.Join(w.dir, "no-cert-dir"),
		"TZ=UTC",
		"GORACE=halt_on_error=1",
		stack.ProviderRules,
	}
}

// tail returns the last n bytes of s.
var tail = stack.Tail

// proc is a running process with its combined output (testkit/stack).
type proc = stack.Proc

// start starts a long-running process.
func (w *world) start(name string, env []string, stdin io.Reader, bin string, args ...string) *proc {
	w.t.Helper()
	p, err := stack.StartProc(name, env, stdin, nil, bin, args...)
	if err != nil {
		w.t.Fatalf("start %s: %v", name, err)
	}
	w.mu.Lock()
	w.procs = append(w.procs, p)
	w.mu.Unlock()
	return p
}

// stop ends a process with SIGTERM (SIGKILL after 15 s) and fails the test if it died of a data race.
func (w *world) stop(p *proc) {
	p.Stop(15 * time.Second)
	if p.Raced() {
		w.t.Errorf("%s: data race:\n%s", p.Name, p.Out.String())
	}
}

func (w *world) stopAll() {
	w.mu.Lock()
	ps := append([]*proc(nil), w.procs...)
	w.mu.Unlock()
	for _, p := range ps {
		w.stop(p)
		if w.t.Failed() {
			w.t.Logf("--- %s output:\n%s", p.Name, stack.Tail(p.Out.String(), 12000))
		}
	}
}

// checkOutputs fails the test if any process printed a canary secret: no log line or error may carry one.
func (w *world) checkOutputs() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range w.procs {
		if p.Leaked() {
			w.t.Errorf("%s printed a secret (a canary) in its output", p.Name)
		}
	}
}

// checkEntries fails the test if an entry of the gateway has a word that must stay in its content instead (12 What stays):
// its value doesn't have the form of its name, and reconciliation would miss it once the content is deleted.
func (w *world) checkEntries() {
	contents, err := audittamper.Contents(context.Background(), w.db)
	if err != nil {
		w.t.Errorf("read the entries' contents: %v", err)
	}
	for _, e := range contents {
		var c map[string]any
		if err := json.Unmarshal(e.Content, &c); err != nil {
			w.t.Errorf("content of %s: %v", e.Event, err)
			continue
		}
		for _, path := range []string{"connector", "op", "tier", "status", "outcome", "code", "decision", "decision.outcome",
			"result.status", "result.last", "refusal.code", "refusal.broker", "file.direction", "file.side", "file.binding"} {
			outer, inner, nested := strings.Cut(path, ".")
			v := c[outer]
			if o, ok := v.(map[string]any); nested && ok {
				v = o[inner]
			} else if nested {
				continue
			}
			if s, ok := v.(string); ok && s != "" {
				w.t.Errorf("%s: %s %q lies in the content", e.Event, path, s)
			}
		}
	}
}

// run runs a short command to completion and returns its stdout and stderr.
func (w *world) run(name string, env []string, stdin string, bin string, args ...string) (string, string, error) {
	w.t.Helper()
	r := stack.Run(context.Background(), env, stdin, bin, args...)
	if strings.Contains(r.Stdout+r.Stderr, canary.Marker) {
		w.t.Errorf("%s printed a secret (a canary)", name)
	}
	if strings.Contains(r.Stderr, "WARNING: DATA RACE") {
		w.t.Errorf("%s: data race:\n%s", name, r.Stderr)
	}
	return r.Stdout, r.Stderr, r.Err
}

// mustRun is run that fails the test on a non-zero exit.
func (w *world) mustRun(name string, env []string, stdin string, bin string, args ...string) string {
	w.t.Helper()
	out, errOut, err := w.run(name, env, stdin, bin, args...)
	if err != nil {
		w.t.Fatalf("%s %s: %v\nstdout:\n%s\nstderr:\n%s", name, strings.Join(args, " "), err, out, errOut)
	}
	return out
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(t testing.TB, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitOutput waits until a process printed text matching re and returns the first submatch (or the match).
func (w *world) waitOutput(p *proc, re *regexp.Regexp, timeout time.Duration) string {
	w.t.Helper()
	got, err := p.WaitOutput(re, timeout)
	if err != nil {
		w.t.Fatal(err)
	}
	return got
}

var (
	reGID = regexp.MustCompile(`(kelso-gw:[A-Za-z0-9]+)`)
	// The enrol code: alone on its line under its label (pkg/termout's Copy; the installer's copy_block).
	reEnrol = regexp.MustCompile(`Enrol code \([^)]*\):?\n\n    (\S+)\n`)
)

// initGateway runs `kelso-gateway init` (the database is migrated by testkit already).
func (w *world) initGateway() {
	w.t.Helper()
	env := append(w.baseEnv(w.dir), w.gwEnv...)
	out := w.mustRun("kelso-gateway init", env, "", bins.gateway, "init", "--origin", w.origin, "--owner-handle", "owner")
	m := reGID.FindStringSubmatch(out)
	e := reEnrol.FindStringSubmatch(out)
	if m == nil || e == nil {
		w.t.Fatalf("init output without identity or enrol code:\n%s", out)
	}
	w.gid, w.enrol = m[1], e[1]
}

// startGateway runs `kelso-gateway serve` and waits until it answers.
func (w *world) startGateway() {
	w.t.Helper()
	env := append(w.baseEnv(w.dir), w.gwEnv...)
	w.releasePort()
	w.gateway = w.start("kelso-gateway serve", env, nil, bins.gateway, "serve")
	hc := newHTTPClient(w.roots, nil, nil)
	waitFor(w.t, "the gateway", 30*time.Second, func() bool {
		select {
		case <-w.gateway.Done:
			w.t.Fatalf("gateway exited: %v\n%s", w.gateway.Err, w.gateway.Out.String())
		default:
		}
		res, err := hc.Get(w.origin + "/.well-known/kelso")
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

// restartGateway stops and starts the gateway.
func (w *world) restartGateway() {
	w.t.Helper()
	w.stop(w.gateway)
	w.startGateway()
}

func (w *world) String() string { return fmt.Sprintf("world(%s)", w.origin) }

// dumpAudit logs the latest audit entries (for failures), read through the owner's session: only the gateway's
// store touches SQL (sqlguard).
func (w *world) dumpAudit(n int) {
	if w.owner == nil {
		return
	}
	var last []json.RawMessage
	for since := 0; ; {
		var page struct {
			Items []struct {
				Seq int `json:"seq"`
			} `json:"items"`
		}
		r := w.owner.call(request{method: "GET", route: "/v1/audit/entries",
			query: map[string][]string{"since_seq": {strconv.Itoa(since)}, "limit": {"500"}}})
		var raw struct {
			Items []json.RawMessage `json:"items"`
		}
		if r.status != http.StatusOK || json.Unmarshal(r.body, &page) != nil || json.Unmarshal(r.body, &raw) != nil || len(page.Items) == 0 {
			break
		}
		last = append(last, raw.Items...)
		since = page.Items[len(page.Items)-1].Seq
	}
	for i := max(0, len(last)-n); i < len(last); i++ {
		w.t.Logf("audit %s", last[i])
	}
}
