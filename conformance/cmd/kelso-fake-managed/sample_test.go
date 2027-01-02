//go:build kelso_e2e

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/managed/fake"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// The TypeScript sample (web/packages/sdk-ts/examples/managed-product.ts) passes the product suite, over the network and
// through the command, as a product of somebody else would. It shares no code with the fake, so a form both Go sides
// got wrong in the same way shows here.
func TestSampleProduct(t *testing.T) {
	if _, err := exec.LookPath("pnpm"); err != nil {
		t.Fatal("pnpm is required (make web-install)")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	product := "http://" + l.Addr().String()
	_ = l.Close()
	dir := t.TempDir()
	s, err := fake.StartSession("", "", product+"/connected", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pkg, err := filepath.Abs("../../../web/packages/sdk-ts")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pnpm", "exec", "vitest", "run", "--testTimeout=120000", "test/examples/product-server.test.ts")
	cmd.Dir = pkg
	cmd.Env = append(os.Environ(), "KELSO_FAKE_INFO="+filepath.Join(dir, "info.json"), "NODE_EXTRA_CA_CERTS="+s.Info.CAFile, "NO_COLOR=1")
	done := make(chan error, 1)
	var out []byte
	go func() {
		var err error
		out, err = cmd.CombinedOutput()
		done <- err
	}()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = request(ctx, http.MethodPost, product+"/stop")
			if err := <-done; err != nil {
				t.Errorf("vitest: %v\n%s", err, out)
			}
		}
	}
	defer stop()
	for request(ctx, http.MethodGet, product+"/ready") != nil {
		select {
		case err := <-done:
			stopped = true
			t.Fatalf("the sample's server ended: %v\n%s", err, out)
		case <-time.After(100 * time.Millisecond):
		}
	}
	for range 2 { // a developer runs it again without starting everything anew
		if err := run(ctx, []string{"check", "-dir", dir, "-product", product}); err != nil {
			stop()
			t.Fatalf("%v\n%s", err, out)
		}
	}
}

// The product of docs/setup/product.md (examples/managed-product-main.ts) takes one person from nothing to a first call, as
// that page says, and only in the browser that began. Nothing it prints holds the code of the return address.
func TestSampleProductMain(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	product := "https://localhost:" + port
	dir := t.TempDir()
	s, err := fake.StartSession("", "", product+"/connected", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ca, err := stack.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.IssuePEM("localhost")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"cert.pem": cert, "key.pem": key} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fakeCA, err := os.ReadFile(s.Info.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	ca.Pool.AppendCertsFromPEM(fakeCA)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pnpm", "sample-product", dir) //nolint:gosec // a fixed program, and a folder of the test
	cmd.Dir = filepath.Join("..", "..", "..", "web", "packages", "sdk-ts")
	cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+s.Info.CAFile, "NO_COLOR=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // pnpm starts a shell, and that the product
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	code := "" // from the return address, which out must not hold
	defer func() {
		cancel()
		<-ended
		if t.Failed() || code == "" || strings.Contains(out.String(), code) {
			t.Errorf("the product printed:\n%s", out.String())
		}
	}()

	me, stranger := newVisitor(t, ca.Pool), newVisitor(t, ca.Pool)
	for me.try(ctx, product+"/") != nil {
		select {
		case <-ended:
			t.Fatal("the product ended")
		case <-time.After(100 * time.Millisecond):
		}
	}
	me.post(product+"/sign-in", "https://elsewhere.test", nil, http.StatusForbidden, "didn't come from")
	me.post(product+"/connect", product, nil, http.StatusForbidden, "Sign in first")
	me.post(product+"/sign-in", product, nil, http.StatusOK, "Connect GitHub")
	page := me.post(product+"/connect", product, nil, http.StatusOK, "Connect GitHub")
	service := me.post(page.String(), s.Info.Gateway, url.Values{"do": {"start"}}, http.StatusOK, "Fake service")
	me.stopAt = "/connected"
	back := me.post(service.String(), s.Info.Gateway, url.Values{"do": {"ok"}, "account": {"583231"}, "label": {"octocat"}}, http.StatusSeeOther, "")
	me.stopAt = ""
	if code = back.Query().Get("code"); code == "" {
		t.Fatal("no code in the return address")
	}
	stranger.get(back.String(), http.StatusForbidden, "Sign in first")
	stranger.post(product+"/sign-in", product, nil, http.StatusOK, "")
	stranger.get(back.String(), http.StatusInternalServerError, "didn't begin the session")
	me.get(back.String(), http.StatusOK, "Connected: octocat")
	me.post(product+"/call", product, url.Values{"owner": {"octocat"}, "name": {"hello"}, "number": {"7"}}, http.StatusOK, "An issue of the fake")
}

// visitor is a browser at the product and the gateway.
type visitor struct {
	t      *testing.T
	hc     *http.Client
	stopAt string // the path of a redirect that isn't followed
}

func newVisitor(t *testing.T, roots *x509.CertPool) *visitor {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	v := &visitor{t: t}
	v.hc = &http.Client{Jar: jar, Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}},
		CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if r.URL.Path == v.stopAt {
				return http.ErrUseLastResponse
			}
			return nil
		}}
	return v
}

func (v *visitor) try(ctx context.Context, address string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	res, err := v.hc.Do(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

func (v *visitor) get(address string, status int, says string) {
	v.t.Helper()
	v.do(http.MethodGet, address, "", nil, status, says)
}

// post sends a form of a page at origin, and returns where the browser is then, or would go next.
func (v *visitor) post(address, origin string, form url.Values, status int, says string) *url.URL {
	v.t.Helper()
	return v.do(http.MethodPost, address, origin, form, status, says)
}

func (v *visitor) do(method, address, origin string, form url.Values, status int, says string) *url.URL {
	v.t.Helper()
	req, err := http.NewRequestWithContext(v.t.Context(), method, address, strings.NewReader(form.Encode()))
	if err != nil {
		v.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
	}
	res, err := v.hc.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		v.t.Fatal(err)
	}
	if text := html.UnescapeString(string(body)); res.StatusCode != status || !strings.Contains(text, says) {
		v.t.Fatalf("%s %s: %d, want %d and %q:\n%s", method, req.URL.Path, res.StatusCode, status, says, text)
	}
	if to, err := res.Location(); err == nil {
		return to
	}
	return res.Request.URL
}

func request(ctx context.Context, method, url string) error {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s: %d", url, res.StatusCode)
	}
	return nil
}
