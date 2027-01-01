package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/gateway/internal/webadmin"
	"viakelso.com/kelso/pkg/gatewayid"
)

func certFile(t *testing.T) string {
	t.Helper()
	c, _ := certAndKey(t)
	return c
}

// certAndKey writes a self-signed certificate and its key.
func certAndKey(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gw.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"gw.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	k := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, k
}

func cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if err := run(context.Background(), args, &out, &errb); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, errb.String())
	}
	return out.String()
}

func TestInitBindRotateAndDiscovery(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)

	r := initJSON(t, "--origin", "https://gw.test", "--owner-handle", "alice")
	if !r.IdentityCreated || r.EnrolCode == "" {
		t.Fatalf("init: %+v", r)
	}
	fp := r.GatewayIdentity
	gid, err := gatewayid.ParseFingerprint(fp)
	if err != nil {
		t.Fatal(err)
	}
	again := cli(t, "init", "--origin", "https://gw.test")
	if !strings.Contains(again, "identity   "+fp+"\n") || strings.Contains(again, "(new") {
		t.Fatalf("second init: %s", again)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir: %v %v", fi, err)
	}

	// Recovery: a new enrol code for the owner, or a user by handle.
	if out := cli(t, "admin", "enrol-code"); !strings.Contains(out, "Open:\n\n    https://gw.test/enrol\n") {
		t.Fatalf("enrol-code: %s", out)
	}
	if out := cli(t, "admin", "enrol-code", "--account", "alice"); !strings.Contains(out, "single use") {
		t.Fatalf("enrol-code --account: %s", out)
	}
	if err := run(context.Background(), []string{"admin", "enrol-code", "--account", "nobody"}, io.Discard, io.Discard); err == nil {
		t.Fatal("enrol code for an unknown handle")
	}

	cert := certFile(t)
	if out := cli(t, "tls", "bind", "--cert", cert); !strings.Contains(out, "recorded 1 TLS key") {
		t.Fatalf("tls bind: %s", out)
	}
	var errb bytes.Buffer
	if err := run(context.Background(), []string{"identity", "rotate"}, io.Discard, &errb); err == nil {
		t.Fatal("rotate without --yes")
	}
	if out := cli(t, "identity", "rotate", "--yes"); !strings.Contains(out, "new gateway identity kelso-gw:") {
		t.Fatalf("rotate: %s", out)
	}

	// Serving binds web sessions to DPoP keys; no development flag is needed.
	ctx := context.Background()
	f := serveFlags{dir: dir, listen: "127.0.0.1:0"}
	g, err := assemble(ctx, f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	// Paginated ops need the cursor key: the wiring derives it from the workspace MAC key, stably.
	k1, v1, err := g.cursors.CursorKey(ctx, g.cfg.Workspace)
	if err != nil || len(k1) != 32 || v1 == 0 {
		t.Fatalf("cursor key: %d bytes, version %d, %v", len(k1), v1, err)
	}
	if k2, _, _ := g.cursors.CursorKey(ctx, g.cfg.Workspace); string(k1) != string(k2) {
		t.Fatal("the cursor key is not stable")
	}
	if k3, err := g.cursors.CursorKeyVersion(ctx, g.cfg.Workspace, v1); err != nil || string(k3) != string(k1) {
		t.Fatalf("the cursor key by its version: %v", err)
	}
	if vk, _, err := g.values.CursorKey(ctx, g.cfg.Workspace); err != nil || len(vk) != 32 || string(vk) == string(k1) {
		t.Fatalf("sealed value key: %d bytes, %v", len(vk), err)
	}
	if _, err := g.values.CursorKeyVersion(ctx, g.cfg.Workspace, v1+1); !errors.Is(err, opruntime.ErrKeyVersion) {
		t.Fatalf("an unknown key version: %v", err)
	}
	// Content tags have their own key: a caller holds both a cursor and a tag.
	if tk, err := g.tags.ContentTagKey(ctx, g.cfg.Workspace); err != nil || len(tk) != 32 || string(tk) == string(k1) {
		t.Fatalf("content tag key: %d bytes, %v", len(tk), err)
	}
	if err := g.refreshBinding(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.handler)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/.well-known/kelso")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var wk gatewayid.WellKnown
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || json.Unmarshal(body, &wk) != nil {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	d, err := wk.Decode()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := system.CertFileSPKI(cert)
	if err != nil {
		t.Fatal(err)
	}
	// A client that pinned the identity printed by init follows the rotation and accepts the recorded TLS key.
	if _, err := d.Verify(gid, "https://gw.test", spki, time.Now()); err != nil {
		t.Fatalf("discovery does not verify: %v\n%s", err, body)
	}
	// The same origin serves the web admin with its security headers.
	want, err := webadmin.Headers()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/approvals"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		for k, v := range want {
			if res.Header.Get(k) != v {
				t.Errorf("GET %s: %s = %q, want %q", path, k, res.Header.Get(k), v)
			}
		}
	}
}

func TestWithAdminRoutesPagesToTheAdmin(t *testing.T) {
	tag := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Served-By", name) })
	}
	h := withAdmin(tag("api"), tag("admin"))
	for _, c := range []struct{ method, path, want string }{
		{"GET", "/", "admin"}, {"HEAD", "/", "admin"}, {"GET", "/device", "admin"}, {"GET", "/assets/a.js", "admin"},
		{"GET", "/v1", "api"}, {"GET", "/healthz", "api"}, {"GET", "/readyz", "api"}, {"HEAD", "/readyz", "api"},
		{"GET", "/v1/approvals", "api"}, {"GET", "/.well-known/kelso", "api"},
		{"GET", "/oauth2/authorize", "api"}, {"GET", "/oauth/callback", "api"}, {"GET", "/mcp", "api"},
		{"POST", "/", "api"}, {"POST", "/v1/auth/sign-in", "api"}, {"DELETE", "/approvals", "api"},
		{"GET", "/v1x", "admin"}, {"GET", "/healthz", "api"}, {"GET", "/readyz", "api"}, {"HEAD", "/readyz", "api"},
		{"GET", "/readyzx", "admin"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, "https://gw.test"+c.path, nil))
		if got := rec.Header().Get("X-Served-By"); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.method, c.path, got, c.want)
		}
	}
}

// Behind a TLS-terminating proxy the tunnel has its own TLS listener and origin: discovery there verifies for the
// tunnel origin and the gateway's own certificate, the API listener doesn't serve the tunnel, and join commands name
// the tunnel origin.
func TestTunnelOnItsOwnListener(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	gid, err := gatewayid.ParseFingerprint(initJSON(t, "--origin", "https://gw.test").GatewayIdentity)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := certAndKey(t)
	ctx := context.Background()
	f := serveFlags{dir: dir, listen: "127.0.0.1:0", tunnelListen: "127.0.0.1:0", tunnelOrigin: "https://gw.test:8444"}
	if _, err := assemble(ctx, f, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("a tunnel listener without a certificate")
	}
	f.cert, f.key = cert, key
	g, err := assemble(ctx, f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	if err := g.loadCert(f); err != nil {
		t.Fatal(err)
	}
	if err := g.refreshBinding(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.tunnelHandler)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/.well-known/kelso")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	var wk gatewayid.WellKnown
	if err := json.Unmarshal(body, &wk); err != nil {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	d, err := wk.Decode()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := system.CertFileSPKI(cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Verify(gid, "https://gw.test:8444", spki, time.Now()); err != nil {
		t.Fatalf("tunnel discovery doesn't verify for the tunnel origin: %v", err)
	}
	for _, route := range []string{brokerv1connect.TunnelRegisterProcedure, brokerv1connect.TunnelConnectProcedure,
		brokerv1connect.TunnelRenewCertificateProcedure} {
		req := httptest.NewRequest(http.MethodPost, "https://gw.test"+route, nil)
		if pattern := g.handler.(*routes.Handler).Pattern(req); pattern != "/" {
			t.Fatalf("the API listener routes %s to %q", route, pattern)
		}
		if pattern := g.tunnelHandler.(*routes.Handler).Pattern(req); pattern != route {
			t.Fatalf("the tunnel listener routes %s to %q", route, pattern)
		}
	}
}

// The state directory a host command acts on, so root can become its owner first: --state-dir in either spelling,
// else KELSO_STATE_DIR (which the install's gateway.env sets), else the default.
func TestStateDirArg(t *testing.T) {
	t.Setenv("KELSO_STATE_DIR", "")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--handle", "ann"}, defaultStateDir},
		{[]string{"--state-dir", "/srv/a"}, "/srv/a"},
		{[]string{"-state-dir=/srv/b", "--handle", "ann"}, "/srv/b"},
		{[]string{"--", "--state-dir", "/srv/c"}, defaultStateDir},
	} {
		if got := stateDirArg(c.args); got != c.want {
			t.Errorf("%v: %q, want %q", c.args, got, c.want)
		}
	}
	t.Setenv("KELSO_STATE_DIR", "/var/lib/kelso/gateway")
	if got := stateDirArg([]string{"--handle", "ann"}); got != "/var/lib/kelso/gateway" {
		t.Errorf("from the env file: %q", got)
	}
	if got := stateDirArg([]string{"--state-dir=/srv/d"}); got != "/srv/d" {
		t.Errorf("the flag wins: %q", got)
	}
}

// TestServeMaxResponseBounds: the response size is refused outside 1 to 1024 MiB, from the flag or the environment,
// before anything starts.
func TestServeMaxResponseBounds(t *testing.T) {
	for _, args := range [][]string{{"--max-response-mib", "0"}, {"--max-response-mib", "1025"},
		{"--max-response-mib", "18446744073709551615"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--max-response-mib") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_MAX_RESPONSE_MIB", "many")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_MAX_RESPONSE_MIB") {
		t.Errorf("env: %v", err)
	}
}

// TestServeRequestLimitBounds: each request limit is refused outside its bounds, from the flag or the environment,
// before anything starts; the defaults and the bounds themselves pass.
func TestServeRequestLimitBounds(t *testing.T) {
	limits := func(args ...string) error {
		var l requestLimits
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		if err := l.register(fs); err != nil {
			return err
		}
		if err := fs.Parse(args); err != nil {
			return err
		}
		if err := l.check(); err != nil {
			return err
		}
		_, err := l.bodies(slog.New(slog.DiscardHandler))
		return err
	}
	const huge = "18446744073709551615"
	for _, tc := range []struct{ flag, env, low, high string }{
		{"--max-request-mib", "KELSO_MAX_REQUEST_MIB", "0", "1025"},
		{"--max-public-request-kib", "KELSO_MAX_PUBLIC_REQUEST_KIB", "0", "2049"},
		{"--max-pending-requests", "KELSO_MAX_PENDING_REQUESTS", "0", huge},
		{"--max-header-kib", "KELSO_MAX_HEADER_KIB", "3", "1025"},
		{"--max-broker-request-mib", "KELSO_MAX_BROKER_REQUEST_MIB", "0", "65"},
		{"--max-device-requests", "KELSO_MAX_DEVICE_REQUESTS", "0", huge},
		{"--request-body-timeout", "KELSO_REQUEST_BODY_TIMEOUT", "0s", "-1s"},
	} {
		for _, v := range []string{tc.low, tc.high} {
			if err := cmdServe(context.Background(), []string{tc.flag, v}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), tc.flag) {
				t.Errorf("%s %s: %v", tc.flag, v, err)
			}
		}
		t.Setenv(tc.env, "many")
		if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), tc.env) {
			t.Errorf("%s: %v", tc.env, err)
		}
		t.Setenv(tc.env, "")
	}
	for _, args := range [][]string{nil,
		{"--max-request-mib", "1024", "--max-public-request-kib", "1048576", "--max-header-kib", "1024", "--max-broker-request-mib", "64"},
		{"--max-request-mib", "1", "--max-public-request-kib", "1", "--max-pending-requests", "1", "--max-header-kib", "4",
			"--max-broker-request-mib", "1", "--max-device-requests", "1", "--request-body-timeout", "1s"}} {
		if err := limits(args...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, f := range []string{"--max-request-mib", "--max-header-kib", "--max-broker-request-mib", "--max-public-request-kib"} {
		if err := limits(f, huge); err == nil {
			t.Errorf("%s %s accepted", f, huge)
		}
	}
}

// TestServeTunnelSendTimeout: the wait for a broker to take a frame is any duration above 0, from the flag or the
// environment; anything else is refused before anything starts.
func TestServeTunnelSendTimeout(t *testing.T) {
	for _, args := range [][]string{{"--tunnel-send-timeout", "0s"}, {"--tunnel-send-timeout", "-1m"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--tunnel-send-timeout") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_TUNNEL_SEND_TIMEOUT", "soon")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_TUNNEL_SEND_TIMEOUT") {
		t.Errorf("env: %v", err)
	}
}

// TestServeCheckTimeout: Check now's wait is any duration above 0 up to 2m, from the flag or the environment; anything else is
// refused before anything starts.
func TestServeCheckTimeout(t *testing.T) {
	// Above 2m is refused too: the broker runs a request at most a grant's largest lim.tmo.
	for _, args := range [][]string{{"--check-timeout", "0s"}, {"--check-timeout", "-5s"}, {"--check-timeout", "2m1s"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--check-timeout") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_CHECK_TIMEOUT", "soon")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_CHECK_TIMEOUT") {
		t.Errorf("env: %v", err)
	}
}

// TestServeTrustPermissionTTL: the push-access cache lifetime is any duration above 0, from the flag or the
// environment; anything else is refused before anything starts.
func TestServeTrustPermissionTTL(t *testing.T) {
	for _, args := range [][]string{{"--trust-permission-ttl", "0s"}, {"--trust-permission-ttl", "-1m"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--trust-permission-ttl") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_TRUST_PERMISSION_TTL", "soon")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_TRUST_PERMISSION_TTL") {
		t.Errorf("env: %v", err)
	}
}

// TestServeAuditRetention: what the retention drops never comes back, so a value that isn't meant stops the start.
func TestServeAuditRetention(t *testing.T) {
	for _, v := range []string{"0", "34", "-400", "400d", "9600h", "", "Keep", "99999999"} {
		if err := cmdServe(context.Background(), []string{"--audit-retention", v}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--audit-retention") {
			t.Errorf("%q: %v", v, err)
		}
	}
	t.Setenv("KELSO_AUDIT_RETENTION", "34")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "KELSO_AUDIT_RETENTION") {
		t.Errorf("env: %v", err)
	}
}

// What the operator says of their backups is told to products, so a value that isn't meant stops the start.
func TestServeBackupDays(t *testing.T) {
	for _, v := range []string{"-1", "30d", "none", "99999999"} {
		if err := cmdServe(context.Background(), []string{"--backup-days", v}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "KELSO_BACKUP_DAYS") {
			t.Errorf("%q: %v", v, err)
		}
	}
}

// TestServeIdempotencyRetention: an Idempotency-Key is kept for any duration of at least 10 minutes, from the flag or
// the environment; anything else is refused before anything starts.
func TestServeIdempotencyRetention(t *testing.T) {
	for _, args := range [][]string{{"--idempotency-retention", "0s"}, {"--idempotency-retention", "9m"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--idempotency-retention") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_IDEMPOTENCY_RETENTION", "soon")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_IDEMPOTENCY_RETENTION") {
		t.Errorf("env: %v", err)
	}
}

// TestServeRawOff: a connector named wrongly would leave its raw requests on unnoticed, so serve refuses to start with
// one kelso doesn't have, from the flag or the environment.
func TestServeRawOff(t *testing.T) {
	err := cmdServe(context.Background(), []string{"--raw-off", "slack", "--raw-off", "Slack"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), `--raw-off "Slack"`) {
		t.Errorf("flag: %v", err)
	}
	t.Setenv("KELSO_RAW_OFF", "slack, slak")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), `--raw-off "slak"`) {
		t.Errorf("env: %v", err)
	}
}

// TestServeChangeSetApplyTimeout: applying a confirmed change set may take any duration above 0, from the flag or the
// environment (default changeset.DefaultApplyTimeout); anything else is refused before anything starts.
func TestServeChangeSetApplyTimeout(t *testing.T) {
	for _, args := range [][]string{{"--change-set-apply-timeout", "0s"}, {"--change-set-apply-timeout", "-1m"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--change-set-apply-timeout") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_CHANGE_SET_APPLY_TIMEOUT", "later")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_CHANGE_SET_APPLY_TIMEOUT") {
		t.Errorf("env: %v", err)
	}
}

// TestServeChangeSetDiffTimeout: working out a proposed change's diff may take any duration above 0, from the flag or
// the environment (default changeset.DefaultDiffTimeout); anything else is refused before anything starts.
func TestServeChangeSetDiffTimeout(t *testing.T) {
	for _, args := range [][]string{{"--change-set-diff-timeout", "0s"}, {"--change-set-diff-timeout", "-1s"}} {
		err := cmdServe(context.Background(), args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--change-set-diff-timeout") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("KELSO_CHANGE_SET_DIFF_TIMEOUT", "never")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "KELSO_CHANGE_SET_DIFF_TIMEOUT") {
		t.Errorf("env: %v", err)
	}
}

func TestServeServiceQuestionRetention(t *testing.T) {
	for _, value := range []string{"0s", "-1s", "500ms", "8761h", "1.5s"} {
		err := cmdServe(context.Background(), []string{"--service-question-retention", value}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--service-question-retention") {
			t.Errorf("%q: %v", value, err)
		}
	}
	t.Setenv("KELSO_SERVICE_QUESTION_RETENTION", "soon")
	if err := cmdServe(context.Background(), nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "KELSO_SERVICE_QUESTION_RETENTION") {
		t.Errorf("env: %v", err)
	}
}
