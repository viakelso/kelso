package system_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/keywrap"
)

// canary is planted in every injected error: it must never reach a response or OnChange.
const canary = "postgres://kelso_app:hunter2@10.9.8.7/kelso"

type pinger struct{ err atomic.Pointer[error] }

func (p *pinger) set(err error) { p.err.Store(&err) }
func (p *pinger) Ping(context.Context) error {
	if e := p.err.Load(); e != nil {
		return *e
	}
	return nil
}

// sqlErr looks like a Postgres server error (pgconn.PgError's SQLState) and carries the canary in its message.
type sqlErr struct{ code string }

func (e sqlErr) Error() string    { return "ERROR: relation does not exist (" + canary + ")" }
func (e sqlErr) SQLState() string { return e.code }

type testBed struct {
	db    *pinger
	kw    *fakes.KeyWrapper
	lag   atomic.Int64
	lagFn func(ctx context.Context) error // optional: runs before the lag is read
	calls atomic.Int32
	clock *fakes.Clock
	wsp   core.WorkspaceID
	mu    sync.Mutex
	seen  []string // OnChange: "check=failing" or "check=ok"
}

func newBed(t *testing.T) *testBed {
	t.Helper()
	b := &testBed{db: &pinger{}, kw: fakes.NewKeyWrapper(), clock: fakes.NewClock(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)),
		wsp: "wsp_health"}
	ctx := context.Background()
	if _, err := b.kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); err != nil {
		t.Fatal(err)
	}
	for _, p := range keys.Purposes {
		if _, err := b.kw.Rotate(ctx, keywrap.WorkspaceID(b.wsp), p); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func (b *testBed) readiness(t *testing.T, mod ...func(*system.ReadinessConfig)) *system.Readiness {
	t.Helper()
	cfg := system.ReadinessConfig{Workspace: b.wsp, Database: b.db, Keys: b.kw, Clock: b.clock,
		Sequencer: func(ctx context.Context, _ core.WorkspaceID) (time.Duration, error) {
			b.calls.Add(1)
			if b.lagFn != nil {
				if err := b.lagFn(ctx); err != nil {
					return 0, err
				}
			}
			return time.Duration(b.lag.Load()), nil
		},
		OnChange: func(check string, err error) {
			if err != nil && strings.Contains(err.Error(), "hunter2") {
				t.Errorf("OnChange(%s) carries the canary: %v", check, err)
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			b.seen = append(b.seen, check+"="+map[bool]string{true: "failing", false: "ok"}[err != nil])
		}}
	for _, m := range mod {
		m(&cfg)
	}
	r, err := system.NewReadiness(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (b *testBed) changes() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.seen
	b.seen = nil
	return out
}

// failing lists the failing checks, sorted.
func failing(res map[string]error) []string {
	var out []string
	for k, v := range res {
		if v != nil {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func TestReadinessChecks(t *testing.T) {
	all := []string{system.CheckDatabase, system.CheckKeys, system.CheckSequencer}
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, b *testBed)
		want   []string
	}{
		{"all ok", func(*testing.T, *testBed) {}, nil},
		{"database unreachable", func(_ *testing.T, b *testBed) { b.db.set(errors.New("dial " + canary)) }, []string{"database"}},
		{"database server error", func(_ *testing.T, b *testBed) { b.db.set(sqlErr{"57P01"}) }, []string{"database"}},
		{"workspace keys disabled", func(t *testing.T, b *testBed) {
			if err := b.kw.Disable(context.Background(), keywrap.WorkspaceID(b.wsp)); err != nil {
				t.Fatal(err)
			}
		}, []string{"keys"}},
		{"identity key disabled", func(t *testing.T, b *testBed) {
			if err := b.kw.Disable(context.Background(), keywrap.WorkspaceDeployment); err != nil {
				t.Fatal(err)
			}
		}, []string{"keys"}},
		{"sequencer behind", func(_ *testing.T, b *testBed) { b.lag.Store(int64(31 * time.Second)) }, []string{"sequencer"}},
		{"sequencer at the limit", func(_ *testing.T, b *testBed) { b.lag.Store(int64(30 * time.Second)) }, nil},
		{"sequencer lag unreadable", func(_ *testing.T, b *testBed) {
			b.lagFn = func(context.Context) error { return sqlErr{"42P01"} }
		}, []string{"sequencer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBed(t)
			tc.break_(t, b)
			res := b.readiness(t).Check(context.Background())
			if got := slices.Sorted(maps.Keys(res)); !slices.Equal(got, all) {
				t.Fatalf("checks %v, want %v", got, all)
			}
			if got := failing(res); !slices.Equal(got, tc.want) {
				t.Fatalf("failing %v, want %v (%v)", got, tc.want, res)
			}
			for name, err := range res {
				if err != nil && strings.Contains(err.Error(), "hunter2") {
					t.Errorf("%s: the reason carries the injected message: %v", name, err)
				}
			}
		})
	}
}

// With the real key backend: a workspace without one of the purposes the gateway uses (a keyring restored from before
// a purpose was added) fails the keys check, and so does a keyring without the gateway identity.
func TestReadinessKeysNeedEveryPurpose(t *testing.T) {
	ctx := context.Background()
	b := newBed(t)
	kr := keyring(t)
	for _, p := range keys.Purposes {
		if _, err := kr.Rotate(ctx, keywrap.WorkspaceID(b.wsp), p); err != nil {
			t.Fatal(err)
		}
	}
	withKeyring := func(c *system.ReadinessConfig) { c.Keys = kr }
	if got := failing(b.readiness(t, withKeyring).Check(ctx)); !slices.Equal(got, []string{"keys"}) {
		t.Fatalf("without the identity: failing %v", got)
	}
	if _, _, err := system.InitIdentity(ctx, kr); err != nil {
		t.Fatal(err)
	}
	if got := failing(b.readiness(t, withKeyring).Check(ctx)); got != nil {
		t.Fatalf("failing %v", got)
	}
	r := b.readiness(t, withKeyring, func(c *system.ReadinessConfig) {
		c.Purposes = append(slices.Clone(keys.Purposes), keywrap.PurposeCredential)
	})
	if got := failing(r.Check(ctx)); !slices.Equal(got, []string{"keys"}) {
		t.Fatalf("missing purpose: failing %v", got)
	}
}

// A check that doesn't answer fails at the timeout, and the others still answer.
func TestReadinessTimeout(t *testing.T) {
	b := newBed(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	b.lagFn = func(ctx context.Context) error {
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		return nil
	}
	r := b.readiness(t, func(c *system.ReadinessConfig) { c.Timeout = 50 * time.Millisecond })
	start := time.Now()
	res := r.Check(context.Background())
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Check took %s", d)
	}
	if got := failing(res); !slices.Equal(got, []string{"sequencer"}) {
		t.Fatalf("failing %v", got)
	}
}

// A probe whose own context ends doesn't fail the checks it shares.
func TestReadinessDetachedFromTheProbe(t *testing.T) {
	b := newBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := failing(b.readiness(t).Check(ctx)); got != nil {
		t.Fatalf("failing %v", got)
	}
}

// Probes within Reuse share one evaluation, also when they arrive together; after Reuse the checks run again.
func TestReadinessReuse(t *testing.T) {
	b := newBed(t)
	r := b.readiness(t)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			res := r.Check(context.Background())
			res[system.CheckDatabase] = errors.New("the caller's copy")
		})
	}
	wg.Wait()
	if n := b.calls.Load(); n != 1 {
		t.Fatalf("%d evaluations for concurrent probes", n)
	}
	if got := failing(r.Check(context.Background())); got != nil {
		t.Fatalf("a caller's change reached the shared result: %v", got)
	}
	b.db.set(errors.New("down"))
	b.clock.Advance(system.DefaultReadyReuse - time.Millisecond)
	if got := failing(r.Check(context.Background())); got != nil || b.calls.Load() != 1 {
		t.Fatalf("within Reuse: %v, %d evaluations", got, b.calls.Load())
	}
	b.clock.Advance(time.Millisecond)
	if got := failing(r.Check(context.Background())); !slices.Equal(got, []string{"database"}) || b.calls.Load() != 2 {
		t.Fatalf("after Reuse: %v, %d evaluations", got, b.calls.Load())
	}
}

// OnChange sees the first failures and every change after, not every probe.
func TestReadinessReportsChanges(t *testing.T) {
	b := newBed(t)
	r := b.readiness(t)
	probe := func() { r.Check(context.Background()); b.clock.Advance(time.Minute) }
	probe()
	if got := b.changes(); got != nil {
		t.Fatalf("healthy start reported %v", got)
	}
	b.db.set(errors.New("down"))
	probe()
	probe()
	if got := b.changes(); !slices.Equal(got, []string{"database=failing"}) {
		t.Fatalf("%v", got)
	}
	b.db.set(nil)
	probe()
	if got := b.changes(); !slices.Equal(got, []string{"database=ok"}) {
		t.Fatalf("%v", got)
	}
}

func TestNewReadinessRefusesMissingPorts(t *testing.T) {
	b := newBed(t)
	lag := func(context.Context, core.WorkspaceID) (time.Duration, error) { return 0, nil }
	for _, cfg := range []system.ReadinessConfig{
		{Workspace: b.wsp, Keys: b.kw, Sequencer: lag},
		{Workspace: b.wsp, Database: b.db, Sequencer: lag},
		{Workspace: b.wsp, Database: b.db, Keys: b.kw},
		{Database: b.db, Keys: b.kw, Sequencer: lag},
	} {
		if _, err := system.NewReadiness(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

// apiServer serves the gateway's API with fakes for every port, readiness from ready.
func apiServer(t *testing.T, wsp core.WorkspaceID, ready func(context.Context) map[string]error) *httptest.Server {
	t.Helper()
	srv, err := httpapi.New(httpapi.Config{Workspace: wsp, PublicOrigin: "https://gw.test",
		Authenticator: &fakes.Authenticator{}, Tokens: &fakes.TokenService{}, Passkeys: &fakes.PasskeyService{},
		AS: &fakes.AuthorizationServer{}, TokenAdmin: &fakes.TokenAdmin{}, Policy: &fakes.PolicyEngine{},
		PolicyStore: &fakes.PolicyStore{}, Approvals: &fakes.ApprovalService{}, Audit: &fakes.AuditLog{},
		AuditMembers: &fakes.Membership{}, Consents: func(context.Context, core.WorkspaceID, core.Origin) error { return nil },
		Catalog: &fakes.Catalog{}, Pipeline: new(pipeline.Pipeline),
		RP:    webauthn.RelyingParty{ID: "gw.test", Origin: "https://gw.test"},
		Ready: ready})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs
}

// get answers a probe's status and its decoded body; the body must be a status, with only check names and
// ok/failing beside it.
func get(t *testing.T, base, path string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "SQLSTATE") {
		t.Fatalf("%s carries a reason: %s", path, raw)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("%s: %v: %s", path, err, raw)
	}
	for k, v := range body {
		switch k {
		case "status":
			if v != "ok" && v != "unavailable" {
				t.Fatalf("%s: status %v", path, v)
			}
		case "checks":
			checks, ok := v.(map[string]any)
			if !ok || path == "/healthz" {
				t.Fatalf("%s: checks %v", path, v)
			}
			for name, s := range checks {
				if !slices.Contains([]string{system.CheckDatabase, system.CheckKeys, system.CheckSequencer}, name) ||
					(s != "ok" && s != "failing") {
					t.Fatalf("%s: check %q = %v", path, name, s)
				}
			}
		default:
			t.Fatalf("%s: field %q in %s", path, k, raw)
		}
	}
	return resp.StatusCode, body
}

// Neither endpoint answers with more than a status: no reason, no value, no workspace.
func TestHealthEndpointsAnswerAStatusOnly(t *testing.T) {
	b := newBed(t)
	r := b.readiness(t, func(c *system.ReadinessConfig) { c.Reuse = -1 })
	hs := apiServer(t, b.wsp, r.Check)
	if code, body := get(t, hs.URL, "/healthz"); code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz: %d %v", code, body)
	}
	if code, _ := get(t, hs.URL, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz: %d", code)
	}
	b.db.set(sqlErr{"57P01"})
	b.lag.Store(int64(time.Hour))
	code, body := get(t, hs.URL, "/readyz")
	if code != http.StatusServiceUnavailable || body["status"] != "unavailable" {
		t.Fatalf("readyz: %d %v", code, body)
	}
	if checks := body["checks"].(map[string]any); checks["database"] != "failing" || checks["sequencer"] != "failing" ||
		checks["keys"] != "ok" {
		t.Fatalf("readyz checks: %v", checks)
	}
	// The process is still up.
	if code, _ := get(t, hs.URL, "/healthz"); code != http.StatusOK {
		t.Fatalf("healthz while not ready: %d", code)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent log writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// proxy is a loopback TCP proxy in front of the test Postgres: Stop makes the database unreachable (and drops
// every open connection), Start brings it back on the same address.
type proxy struct {
	t      *testing.T
	target string
	addr   string
	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
}

func newProxy(t *testing.T, target string) *proxy {
	p := &proxy{t: t, target: target, conns: map[net.Conn]struct{}{}}
	p.Start()
	t.Cleanup(p.Stop)
	return p
}

func (p *proxy) Start() {
	p.t.Helper()
	addr := p.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	for range 50 { // the port was just closed; retry briefly while the kernel releases it
		if ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		p.t.Fatalf("proxy listen: %v", err)
	}
	p.mu.Lock()
	p.ln, p.addr = ln, ln.Addr().String()
	p.mu.Unlock()
	go p.serve(ln)
}

func (p *proxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		up, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", p.target)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		p.conns[c], p.conns[up] = struct{}{}, struct{}{}
		p.mu.Unlock()
		go func() { _, _ = io.Copy(up, c); _ = up.Close(); _ = c.Close() }()
		go func() { _, _ = io.Copy(c, up); _ = up.Close(); _ = c.Close() }()
	}
}

func (p *proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln != nil {
		_ = p.ln.Close()
		p.ln = nil
	}
	for c := range p.conns {
		_ = c.Close()
	}
	clear(p.conns)
}

// /readyz fails while Postgres is gone and recovers when it is back, through the real store and audit sequencer.
// The sequencer check fails when an entry waits too long and recovers when the sequencer catches up.
func TestReadyzFollowsPostgres(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	u, err := url.Parse(db.AppDSN)
	if err != nil {
		t.Fatal(err)
	}
	px := newProxy(t, u.Host)
	u.Host = px.addr
	st, err := store.Open(ctx, u.String(), store.Options{ConnectTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	kw := fakes.NewKeyWrapper()
	if _, err := kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); err != nil {
		t.Fatal(err)
	}
	km := keys.New(st, kw)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	wsp := core.WorkspaceID(res.WorkspaceID)
	alog, err := audit.New(st, km, audit.Config{Host: "gw.test", Pins: audit.NewMemoryPins()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alog.Sequence(ctx, wsp); err != nil { // the bootstrap's own entries
		t.Fatal(err)
	}
	r, err := system.NewReadiness(system.ReadinessConfig{Workspace: wsp, Database: st, Keys: kw,
		Sequencer: system.StoreSequencerLag(st.WithWorkspace), Reuse: -1, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	hs := apiServer(t, wsp, r.Check)
	ready := func() (int, map[string]any) {
		t.Helper()
		code, body := get(t, hs.URL, "/readyz")
		checks, _ := body["checks"].(map[string]any)
		return code, checks
	}
	if code, checks := ready(); code != http.StatusOK {
		t.Fatalf("ready at start: %d %v", code, checks)
	}
	// serve's wiring, with its log lines.
	var logs syncBuffer
	wired := system.StoreReadiness(wsp, st, kw, nil, nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if res := wired.Check(ctx); failing(res) != nil {
		t.Fatalf("serve's readiness at start: %v", res)
	}

	px.Stop()
	time.Sleep(system.DefaultReadyReuse + 100*time.Millisecond) // past the reuse of the result at start
	if got := failing(wired.Check(ctx)); !slices.Equal(got, []string{"database", "sequencer"}) {
		t.Fatalf("serve's readiness, Postgres gone: %v", got)
	}
	code, checks := ready()
	if code != http.StatusServiceUnavailable || checks["database"] != "failing" || checks["sequencer"] != "failing" ||
		checks["keys"] != "ok" {
		t.Fatalf("Postgres gone: %d %v", code, checks)
	}
	px.Start()
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, checks = ready()
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not ready after Postgres came back: %d %v", code, checks)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for failing(wired.Check(ctx)) != nil { // its result is reused for a second
		if time.Now().After(deadline) {
			t.Fatalf("serve's readiness after Postgres came back: %v", wired.Check(ctx))
		}
		time.Sleep(100 * time.Millisecond)
	}
	text := logs.String()
	for _, want := range []string{`"msg":"not ready","check":"database"`, `"msg":"not ready","check":"sequencer"`,
		`"msg":"ready again","check":"database"`, `"msg":"ready again","check":"sequencer"`} {
		if !strings.Contains(text, want) {
			t.Errorf("serve's log lacks %s:\n%s", want, text)
		}
	}
	host, port, _ := net.SplitHostPort(px.addr)
	for _, secret := range []string{"kelso-app-test-only", "kelso_app", "postgres://", host + ":" + port, db.Schema} {
		if strings.Contains(text, secret) {
			t.Errorf("serve's log carries %q:\n%s", secret, text)
		}
	}

	// An entry that waits longer than MaxLag fails the check until the sequencer runs.
	if err := st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return alog.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditCall, Event: "call.completed",
			Time: time.Now(), Fields: map[string]any{"summary": "readiness"}})
	}); err != nil {
		t.Fatal(err)
	}
	if code, checks := ready(); code != http.StatusOK {
		t.Fatalf("a fresh entry failed readiness: %d %v", code, checks)
	}
	strict, err := system.NewReadiness(system.ReadinessConfig{Workspace: wsp, Database: st, Keys: kw,
		Sequencer: system.StoreSequencerLag(st.WithWorkspace), Reuse: -1, MaxLag: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if res := strict.Check(ctx); !slices.Equal(failing(res), []string{"sequencer"}) {
		t.Fatalf("sequencer behind: %v", res)
	}
	if n, err := alog.Sequence(ctx, wsp); err != nil || n != 1 {
		t.Fatalf("sequence: %d %v", n, err)
	}
	if res := strict.Check(ctx); failing(res) != nil {
		t.Fatalf("after the sequencer ran: %v", res)
	}
}

// The audit outbox check joins the checks only when wired, and fails while the outbox reports a stuck entry.
func TestReadinessOutbox(t *testing.T) {
	b := newBed(t)
	ctx := context.Background()
	if _, ok := b.readiness(t, func(c *system.ReadinessConfig) { c.Reuse = -1 }).Check(ctx)[system.CheckOutbox]; ok {
		t.Fatal("the outbox check without an outbox")
	}
	var stuck atomic.Bool
	r := b.readiness(t, func(c *system.ReadinessConfig) {
		c.Reuse = -1
		c.Outbox = func(context.Context) error {
			if stuck.Load() {
				return errors.New("1 audit outbox entries stuck")
			}
			return nil
		}
	})
	if res := r.Check(ctx); res[system.CheckOutbox] != nil || len(failing(res)) != 0 {
		t.Fatalf("ok outbox: %v", res)
	}
	stuck.Store(true)
	if res := r.Check(ctx); res[system.CheckOutbox] == nil {
		t.Fatalf("stuck outbox: %v", res)
	}
}

// The losses check joins the checks only when wired, and fails while entries are lost that the log doesn't mention.
func TestReadinessLosses(t *testing.T) {
	b := newBed(t)
	ctx := context.Background()
	if _, ok := b.readiness(t, func(c *system.ReadinessConfig) { c.Reuse = -1 }).Check(ctx)[system.CheckLosses]; ok {
		t.Fatal("the losses check without a log")
	}
	r := b.readiness(t, func(c *system.ReadinessConfig) {
		c.Losses = func(context.Context) error { return errors.New("3 audit entries were lost") }
	})
	if res := r.Check(ctx); res[system.CheckLosses] == nil {
		t.Fatalf("lost entries: %v", res)
	}
}
