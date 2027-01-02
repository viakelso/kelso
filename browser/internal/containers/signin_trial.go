//go:build kelso_container

package containers

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/backend/backendtest"
)

// SignInTrial is the real browser behind the gateway's opt-in sign-in test. Its site is a Unix socket behind a container,
// on an address outside every Docker subnet, like trial_test.go. No port of the test machine is exposed to a browser.
type SignInTrial struct {
	*Backend
	t                           *testing.T
	name, tools, dir, far, gate string
	mu                          sync.Mutex
	runs                        map[string]backend.Browser
	pages                       map[string]*backendtest.Page
}

// NewSignInTrial builds the shipped image and the existing trial's tools, and serves the isolated test site.
func NewSignInTrial(t *testing.T, root string, site http.Handler) *SignInTrial {
	t.Helper()
	name := "signin-" + strings.ToLower(rand.Text()[:8])
	dir, err := os.MkdirTemp("", "kelso-signin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	image, tools := "kelso-browser-signin-test", "kelso-browser-signin-tools"
	for _, args := range [][]string{{filepath.Join(root, "scripts/browser-image.sh"), image, image + "-worker"},
		{"docker", "build", "-q", "--build-arg", "IMAGE=" + image, "-t", tools, filepath.Join(root, "browser/internal/containers/testdata")}} {
		cmd := exec.CommandContext(t.Context(), args[0], args[1:]...) //nolint:gosec // fixed generator commands in the test checkout
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("images: %v\n%s", err, out)
		}
	}
	n := rand.Text()
	r := &SignInTrial{t: t, name: name, tools: tools, dir: dir, far: fmt.Sprintf("10.216.%d.%d", n[0], n[1]), runs: map[string]backend.Browser{}, pages: map[string]*backendtest.Page{}}
	doors := filepath.Join(dir, "doors")
	if err := os.Mkdir(doors, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(doors, "site"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: site, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })
	// The same site over HTTPS, for what Chromium gives to secure pages only. Its certificate is Go's own for tests.
	secure := httptest.NewUnstartedServer(site)
	_ = secure.Listener.Close()
	if secure.Listener, err = (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(doors, "secure")); err != nil {
		t.Fatal(err)
	}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	b, err := Open(t.Context(), Config{Name: name, Image: image, Dir: filepath.Join(dir, "run"), Memory: 1500 << 20,
		View: netip.AddrPortFrom(netip.MustParseAddr(r.far), 8002), Private: []string{"site.test"},
		proxyArgs: []string{"--add-host", "site.test:" + r.far}})
	if err != nil {
		t.Fatal(err)
	}
	r.Backend = b
	t.Cleanup(r.clean)
	cmd := exec.Command("docker", "run", //nolint:gosec,noctx // fixed test container, ends with its input
		"-i", "--rm", "--name", name+"-doors", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--network", b.outside(), "-v", doors+":/run/doors", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--pids-limit", "128", "--memory", "128m", "--cpus", "0.5", tools, "start-doors", "8000=site", "8443=secure")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		out, err := exec.CommandContext(t.Context(), "docker", "inspect", "-f", `{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}`, name+"-doors").Output() //nolint:gosec // this test's random container name
		ip, parseErr := netip.ParseAddr(strings.TrimSpace(string(out)))
		if err == nil && parseErr == nil && ip.Is4() {
			r.gate = ip.String()
			break
		}
		if time.Now().After(end) {
			t.Fatal("the isolated site's container did not start")
		}
	}
	if err := r.ip(name+"-doors", "address", "add", r.far+"/32", "dev", "lo"); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *SignInTrial) ip(container string, args ...string) error {
	command := append([]string{"run", "--rm", "--name", r.name + "-ip", "--network", "container:" + container,
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--memory", "50m", "--cpus", "0.5", r.tools, "ip"}, args...)
	out, err := exec.CommandContext(r.t.Context(), "docker", command...).CombinedOutput() //nolint:gosec // the trial's own network namespace
	if err != nil {
		return fmt.Errorf("isolated site route: %w: %s", err, out)
	}
	return nil
}

// Start adds the test site's one route after the production backend has started its browser.
func (r *SignInTrial) Start(ctx context.Context, spec backend.Spec) (backend.Browser, error) {
	b, err := r.Backend.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	s := b.(*session)
	if err := r.ip(s.name+"-egress", "route", "add", r.far, "via", r.gate); err != nil {
		_ = b.Stop(ctx)
		return nil, err
	}
	r.mu.Lock()
	r.runs[spec.Profile] = b
	r.mu.Unlock()
	return b, nil
}

// Go visits the isolated sign-in page as test setup; the person's input still passes through the gateway viewer.
func (r *SignInTrial) Go(profile string) {
	r.t.Helper()
	r.mu.Lock()
	b := r.runs[profile]
	r.mu.Unlock()
	if b == nil {
		r.t.Fatal("profile has no test browser")
	}
	page := backendtest.Open(r.t, func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.CDP) })
	if !page.Go("http://site.test:8000/") {
		r.t.Fatal("the isolated sign-in page did not load")
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		var ready bool
		page.JS(&ready, "document.readyState === 'complete' && document.querySelector('button') !== null")
		if ready {
			r.mu.Lock()
			r.pages[profile] = page
			r.mu.Unlock()
			return
		}
		if time.Now().After(end) {
			r.t.Fatal("the isolated sign-in form did not become ready")
		}
	}
}

// Focused observes the window focus after the person's first click, which some window managers use only to focus it.
func (r *SignInTrial) Focused(profile string) bool {
	r.mu.Lock()
	page := r.pages[profile]
	r.mu.Unlock()
	if page == nil {
		return false
	}
	var focused bool
	page.JS(&focused, "document.hasFocus()")
	return focused
}

func (r *SignInTrial) clean() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := r.remove(ctx, hostLabel+"="+r.name); err != nil {
		r.t.Error(err)
	}
	out, err := docker(ctx, "volume", "ls", "-q", "--filter", "label="+hostLabel+"="+r.name)
	if err == nil && strings.TrimSpace(out) != "" {
		_, err = docker(ctx, append([]string{"volume", "rm"}, strings.Fields(out)...)...)
	}
	if err != nil {
		r.t.Error(err)
	}
}
