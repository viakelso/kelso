package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/fakegithub"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/webadmin"
)

// TestWebAdminAgainstRealGateway runs the web admin's Playwright suite for the real gateway (web/apps/admin/e2e-real)
// against `kelso-gateway serve` with a fresh database: enrol, sign-in, a broker joining (the real kelso-broker
// binary), connection create with step-up, a CLI device sign-in and an op call held for approval, the approval
// decided in the browser, and the audit view. The gateway serves the admin it embeds, with its security headers, next
// to the API; a TLS-terminating front on https://localhost passes everything to it (as a reverse proxy would), with
// a self-signed certificate that the browser accepts by its SPKI hash and that `tls bind` records, so brokers and
// the CLI trust it through the binding.
//
// It is opt-in (KELSO_WEB_E2E=1, `make e2e-real`): it builds the broker and CLI binaries and needs the admin build
// embedded (make webadmin) and Playwright's Chromium. Everything listens on loopback.
func TestWebAdminAgainstRealGateway(t *testing.T) {
	if os.Getenv("KELSO_WEB_E2E") == "" {
		t.Skip("set KELSO_WEB_E2E=1 to run the web admin against a real gateway (make e2e-real)")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	admin := filepath.Join(root, "web", "apps", "admin")
	if _, err := os.Stat(filepath.Join(root, "gateway", "internal", "webadmin", "static", "index.html")); err != nil {
		t.Fatalf("the embedded admin build is missing: run make webadmin (%v)", err)
	}
	db := testkit.NewDB(t, migrations.FS)
	work := t.TempDir()
	dir := filepath.Join(work, "gateway")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)

	front, err := testkit.Listen("127.0.0.1:0") // the browser's origin: never a port Chrome refuses
	if err != nil {
		t.Fatal(err)
	}
	origin := fmt.Sprintf("https://localhost:%d", front.Addr().(*net.TCPAddr).Port)
	ir := initJSON(t, "--origin", origin, "--owner-handle", "owner")
	fingerprint := ir.GatewayIdentity
	code := []string{"", ir.EnrolCode}
	if ir.EnrolCode == "" {
		t.Fatalf("init printed no enrol code: %+v", ir)
	}
	cert, key, spki := localhostCert(t, work)
	cli(t, "tls", "bind", "--cert", cert)

	apiAddr, releaseAPI := reserveAddr(t)
	tunnelAddr, releaseTunnel := reserveAddr(t)
	tunnelOrigin := "https://localhost:" + strings.Split(tunnelAddr, ":")[1]
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	served := make(chan error, 1)
	releaseAPI()
	releaseTunnel()
	go func() {
		served <- run(ctx, []string{"serve", "--listen", apiAddr, "--tls-cert", cert, "--tls-key", key,
			"--tunnel-listen", tunnelAddr, "--tunnel-origin", tunnelOrigin, "--trusted-proxy", "127.0.0.1/32"}, logs, logs)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("serve did not stop")
		}
		if t.Failed() {
			t.Logf("gateway log (tail):\n%s", tail(logs.String(), 120))
		}
	})
	waitHTTP(t, "http://"+apiAddr+"/.well-known/kelso")
	// The gateway itself serves the admin with its security headers (CSP with Trusted Types, frame-ancestors).
	want, err := webadmin.Headers()
	if err != nil {
		t.Fatal(err)
	}
	page, err := http.Get("http://" + apiAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = page.Body.Close()
	for k, v := range want {
		if page.StatusCode != http.StatusOK || page.Header.Get(k) != v {
			t.Fatalf("GET /: %d, %s = %q, want %q", page.StatusCode, k, page.Header.Get(k), v)
		}
	}

	srv := &http.Server{Handler: frontHandler(t, "http://"+apiAddr, logs), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.ServeTLS(front, cert, key) }()
	t.Cleanup(func() { _ = srv.Close() })

	bin := filepath.Join(work, "bin")
	// The broker is built with the end-to-end hook, so KELSO_E2E_SERVICES sends its GitHub calls to the fake.
	goBuild(t, root, filepath.Join(bin, "kelso-broker"), "./broker/cmd/kelso-broker", "kelso_e2e")
	gh := startFakeGitHub(t, work)
	goBuild(t, root, filepath.Join(bin, "kelso"), "./cli/cmd/kelso")

	args := []string{"exec", "playwright", "test", "--config", "playwright.real.config.ts"}
	if extra := os.Getenv("KELSO_WEB_E2E_ARGS"); extra != "" {
		args = append(args, strings.Fields(extra)...)
	}
	pw := exec.CommandContext(ctx, "pnpm", args...) //nolint:gosec // fixed command; extra arguments come from the developer's environment
	pw.Dir = admin
	pw.Env = append(os.Environ(),
		"KELSO_E2E_REAL=1",
		"KELSO_E2E_ORIGIN="+origin,
		"KELSO_E2E_ENROL_CODE="+code[1],
		"KELSO_E2E_GATEWAY_IDENTITY="+fingerprint,
		"KELSO_E2E_TUNNEL_ORIGIN="+tunnelOrigin,
		"KELSO_E2E_SPKI="+spki,
		"KELSO_E2E_BIN="+bin,
		"KELSO_E2E_WORK="+filepath.Join(work, "e2e"),
		"KELSO_E2E_GITHUB_SERVICES="+gh.services,
		"KELSO_E2E_GITHUB_CA="+gh.ca,
		"KELSO_E2E_GITHUB_LOG="+gh.log,
	)
	pw.Stdout, pw.Stderr = os.Stdout, os.Stderr
	if err := pw.Run(); err != nil {
		t.Fatalf("the Playwright suite for the real gateway failed: %v", err)
	}
}

// frontHandler passes every request to the gateway as a TLS-terminating reverse proxy does (Host kept,
// X-Forwarded-* set): the gateway serves the API and the embedded admin alike. Refusals are written to log with their
// content type, to tell the gateway's answers from the proxy's.
func frontHandler(t *testing.T, api string, log io.Writer) http.Handler {
	t.Helper()
	target, err := url.Parse(api)
	if err != nil {
		t.Fatal(err)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode >= http.StatusBadRequest {
				_, _ = fmt.Fprintf(log, "front: %s %s -> %d %s\n", res.Request.Method, res.Request.URL.Path, res.StatusCode, res.Header.Get("Content-Type"))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			_, _ = fmt.Fprintf(log, "front: %s %s: proxy error: %v\n", r.Method, r.URL.Path, err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

// localhostCert writes a self-signed certificate for localhost and returns its files and the base64 SHA-256 of
// its SPKI (Chromium's --ignore-certificate-errors-spki-list).
func localhostCert(t *testing.T, dir string) (cert, key, spki string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "localhost.pem"), filepath.Join(dir, "localhost-key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return cert, key, base64.StdEncoding.EncodeToString(sum[:])
}

// fakeGitHub is a loopback fakegithub that the broker reaches through its end-to-end hook (KELSO_E2E_SERVICES).
type fakeGitHub struct {
	services string // KELSO_E2E_SERVICES for the broker
	ca       string // PEM of its self-signed certificate, as the broker's SSL_CERT_FILE
	log      string // "METHOD PATH" per request it answered
}

func startFakeGitHub(t *testing.T, dir string) fakeGitHub {
	t.Helper()
	cert, caPEM, err := fakegithub.Cert()
	if err != nil {
		t.Fatal(err)
	}
	gh := fakeGitHub{ca: filepath.Join(dir, "github-ca.pem"), log: filepath.Join(dir, "github-requests.log")}
	if err := os.WriteFile(gh.ca, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(gh.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gh.services = fakegithub.Host + "=" + ln.Addr().String()
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: fakegithub.Handler(log),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return gh
}

// reserveAddr returns a loopback address held until release, to be called just before serve binds it.
func reserveAddr(t *testing.T) (addr string, release func()) {
	t.Helper()
	addr, release, err := testkit.ReserveAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return addr, release
}

func waitHTTP(t *testing.T, u string) {
	t.Helper()
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, err := c.Get(u)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway did not come up at %s: %v", u, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func goBuild(t *testing.T, root, out, pkg string, tags ...string) {
	t.Helper()
	args := []string{"build", "-o", out}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	cmd := exec.Command("go", append(args, pkg)...) // #nosec G204 -- fixed packages of this repository
	cmd.Dir = root
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// syncBuffer is a bytes.Buffer safe for the gateway's concurrent log writes.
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

var _ io.Writer = (*syncBuffer)(nil)
