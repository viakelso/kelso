//go:build kelso_e2e

package main

import (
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
	var out stack.SyncBuffer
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
	order := func(body string) {
		t.Helper()
		res, err := http.Post(s.Info.Control, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode >= 300 {
			t.Fatalf("%s: %s", body, res.Status)
		}
	}
	says := func(want string) {
		t.Helper()
		// The line may still be on its way when the browser has its answer.
		for end := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), want); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Errorf("the product's log doesn't say %q", want)
				return
			}
		}
	}
	order(`{"do":"hold"}`)
	me.post(product+"/sign-in", product, nil, http.StatusServiceUnavailable, "isn't ready yet")
	says("waits for its store in the pool")
	order(`{"do":"release"}`)
	me.post(product+"/sign-in", "https://elsewhere.test", nil, http.StatusForbidden, "didn't come from")
	me.post(product+"/connect", product, nil, http.StatusForbidden, "Sign in first")
	me.post(product+"/sign-in", product, nil, http.StatusOK, "Connect GitHub")
	order(`{"do":"answer","answer":{"operation":"createConnectSession","code":"ceiling_denied","detail":"github"}}`)
	me.post(product+"/connect", product, nil, http.StatusOK, "can't be connected at the moment")
	says("ceiling_denied (github)")
	says("oauth-app list")

	// The person declines: kelso gives no code, and the address is taken away all the same.
	page := me.post(product+"/connect", product, nil, http.StatusOK, "Connect GitHub")
	order(`{"do":"sign_in","sign_in":{"result":"declined"}}`)
	if at := me.post(page.String(), s.Info.Gateway, url.Values{"do": {"start"}}, http.StatusOK, "Not connected: failed"); at.Path != "/" || at.RawQuery != "" {
		t.Errorf("after declining the browser is at %s", at)
	}

	page = me.post(product+"/connect", product, nil, http.StatusOK, "Connect GitHub")
	service := me.post(page.String(), s.Info.Gateway, url.Values{"do": {"start"}}, http.StatusOK, "Fake service")
	me.stopAt = "/connected"
	back := me.post(service.String(), s.Info.Gateway, url.Values{"do": {"ok"}, "account": {"583231"}, "label": {"octocat"}}, http.StatusSeeOther, "")
	me.stopAt = ""
	if code = back.Query().Get("code"); code == "" {
		t.Fatal("no code in the return address")
	}
	get := func(v *visitor, says string) {
		t.Helper()
		if at := v.get(back.String(), http.StatusOK, says); at.Path != "/" || at.RawQuery != "" {
			t.Errorf("after coming back the browser is at %s", at)
		}
	}
	get(stranger, "Sign in as person-1")
	stranger.post(product+"/sign-in", product, nil, http.StatusOK, "")
	get(stranger, "That didn't work")
	says("didn't begin the session")
	order(`{"do":"answer","answer":{"operation":"completeConnectSession","lost":true}}`)
	get(me, "Connected: octocat") // the product completes it once more
	says("connecting, once more")

	// A new sign-in ends the old cookie.
	at, _ := url.Parse(product)
	old := me.hc.Jar.Cookies(at)
	me.post(product+"/sign-in", product, nil, http.StatusOK, "Connected: octocat")
	stranger.hc.Jar.SetCookies(at, []*http.Cookie{{Name: old[0].Name, Value: old[0].Value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	stranger.get(product, http.StatusOK, "Sign in as person-1")

	call := func(says string) {
		t.Helper()
		me.post(product+"/call", product, url.Values{"owner": {"octocat"}, "name": {"hello"}, "number": {"7"}}, http.StatusOK, says)
	}
	outcome := func(says string) {
		t.Helper()
		me.post(product+"/outcome", product, nil, http.StatusOK, says)
	}
	// It ran, and its answer was lost. Nothing new starts before the product knows.
	order(`{"do":"answer","answer":{"operation":"callOp","lost":true}}`)
	call("No final answer came.")
	call("First ask what became of the last call.")
	outcome(`"done"`)
	outcome("No call is open.")
	// It never ran.
	order(`{"do":"answer","answer":{"operation":"callOp","code":"internal"}}`)
	call("No final answer came.")
	order(`{"do":"answer","answer":{"operation":"getManagedOutcome","code":"check_unavailable"}}`)
	outcome("Ask again later.")
	outcome("kelso knows nothing of that call.")
	// kelso's refusal is its last word.
	order(`{"do":"answer","answer":{"operation":"callOp","code":"ceiling_denied","detail":"github.issue.get"}}`)
	call("kelso refused the call.")
	outcome("No call is open.")
	call("An issue of the fake")
}

// An info.json that can't be read holds private keys all the same, and a parser's error quotes what it read.
func TestSampleProductKeepsABrokenKeyToItself(t *testing.T) {
	for _, text := range []string{`{"manage_key": KELSOCANARY-key}`, `{"gateway": "https://localhost", "return_url": "https://localhost/c", "manage_key": {"kty": "EC", "crv": "P-256", "d": "KELSOCANARY-key"}}`} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "info.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "pnpm", "sample-product", dir) //nolint:gosec // a fixed program, and a folder of the test
		cmd.Dir = filepath.Join("..", "..", "..", "web", "packages", "sdk-ts")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "can't be used") || strings.Contains(string(out), "KELSOCANARY") {
			t.Errorf("%v\n%s", err, out)
		}
	}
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

func (v *visitor) get(address string, status int, says string) *url.URL {
	v.t.Helper()
	return v.do(http.MethodGet, address, "", nil, status, says)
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
