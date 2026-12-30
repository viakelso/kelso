//go:build kelso_container

// Package containertest tries the walls of a browser session with real containers, a real Chromium and a real Neko (38
// Leases, The container, The way out, The live view): `make browser-container`. It needs Docker 28 or later and about
// 3 GB of memory, and isn't part of `make check`.
//
// The stand-in for kelso-browserd is this test binary, started again as a process of its own, so that it can be killed.
package containertest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"viakelso.com/kelso/browser/internal/deadline"
)

const (
	image  = "kelso-browser-trial"
	lease  = 12 * time.Second
	uid    = "10001" // the browser's user
	asHost = "KELSO_TEST_BROWSERD"
	admin  = "keeper"
)

func TestMain(m *testing.M) {
	if plan := os.Getenv(asHost); plan != "" {
		browserd(plan)
		return
	}
	os.Exit(m.Run())
}

// container is one `docker run -i`. First goes to its input before the answers.
type container struct {
	Args  []string
	First string
	Log   string
}

// browserd starts containers and passes answers on to them, every second.
func browserd(plan string) {
	var cs []container
	if err := json.Unmarshal([]byte(plan), &cs); err != nil {
		panic(err)
	}
	var in []io.Writer
	for _, c := range cs {
		log, err := os.Create(c.Log)
		if err != nil {
			panic(err)
		}
		cmd := exec.Command("docker", append([]string{"run", "-i"}, c.Args...)...)
		cmd.Stdout, cmd.Stderr = log, log
		w, err := cmd.StdinPipe()
		if err != nil {
			panic(err)
		}
		if err := cmd.Start(); err != nil {
			panic(err)
		}
		_, _ = io.WriteString(w, c.First)
		in = append(in, w)
	}
	for ; ; time.Sleep(time.Second) {
		until := deadline.Now() + lease
		for _, w := range in {
			_ = deadline.Send(w, until)
		}
	}
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// build makes the image, once per run of the tests.
var build = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "kelso-browser-trial")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command("go", "build", "-o", dir, "../cmd/kelso-browser-init", "../cmd/kelso-browser-egress")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	if err := os.CopyFS(dir, os.DirFS("testdata")); err != nil {
		return err
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", image, dir).CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
})

// site is the one host the browser may reach.
type site struct {
	mu    sync.Mutex
	typed []string
	beat  time.Time // the last request of the page
	open  int       // connections that are held open
	cut   time.Time // when the last of them broke
}

func newSite(t *testing.T, socket string) *site {
	s := &site{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><title>site</title><textarea autofocus style="width:90vw;height:80vh"></textarea><script>
			onkeydown = e => fetch('/typed?key=' + e.key, {method: 'POST'});
			setInterval(() => { fetch('/beat'); document.querySelector('textarea').value = Date.now(); }, 200);
			new WebSocket('ws://' + location.host + '/hold');
		</script>`)
	})
	mux.HandleFunc("/typed", func(_ http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.typed = append(s.typed, r.FormValue("key"))
	})
	mux.HandleFunc("/beat", func(http.ResponseWriter, *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.beat = time.Now()
	})
	mux.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.open++
		s.mu.Unlock()
		_, _, _ = c.Read(context.Background())
		s.mu.Lock()
		defer s.mu.Unlock()
		s.open--
		s.cut = time.Now()
	})
	serve(t, socket, mux)
	return s
}

func (s *site) last() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.beat
}

func listen(t *testing.T, socket string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func serve(t *testing.T, socket string, h http.Handler) {
	t.Helper()
	ln := listen(t, socket)
	hs := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
}

func (s *site) keys() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := strings.Join(s.typed, "")
	s.typed = nil
	return k
}

// running is a browser session.
type running struct {
	*testing.T
	name    string
	site    *site
	inside  string // the network of the browser, without the last number
	outside string // the network of the proxy, the doors and the people
	far     string // the site's address, in none of the proxy's networks: it refuses those, whatever is allowed
	daemon  *exec.Cmd
	dir     string
}

// The ports of the container "doors", behind which the test itself is.
const (
	sitePort   = "8000"
	viewerPort = "8001"
	viewPort   = "8002"
)

// broken is set when a session didn't start: the next ones wouldn't either.
var broken bool

func start(t *testing.T) *running {
	t.Helper()
	if broken {
		t.Fatal("an earlier session didn't start")
	}
	if err := build(); err != nil {
		t.Fatal(err)
	}
	var random [1]byte
	_, _ = rand.Read(random[:])
	n := random[0]
	r := &running{T: t, name: fmt.Sprintf("kelso-browser-trial-%d-%d", os.Getpid(), n), dir: t.TempDir(),
		inside: fmt.Sprintf("10.213.%d.", n), outside: fmt.Sprintf("10.214.%d.", n), far: fmt.Sprintf("10.215.%d.1", n)}
	if err := os.Mkdir(filepath.Join(r.dir, "doors"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.site = newSite(t, r.door("site"))
	t.Cleanup(r.clean)
	docker(t, "network", "create", "--internal", "--subnet", r.inside+"0/28", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", r.name+"-in")
	docker(t, "network", "create", "--subnet", r.outside+"0/28", r.name+"-out")
	r.doors()

	proxy := r.inside + "3:3128"
	first, _ := json.Marshal(map[string]any{"listen": proxy, "hosts": []string{"site.test:" + sitePort}, "private": []string{"site.test"}})
	users, _ := json.Marshal([]map[string]any{
		{"username": admin, "password": "p", "profile": map[string]any{"is_admin": true, "can_login": true, "can_connect": true, "can_host": true}},
		{"username": "ann", "password": "p", "profile": watcher}, {"username": "bob", "password": "p", "profile": watcher},
	})
	limits := []string{"--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "400", "--memory", "1500m", "--memory-swap", "1500m", "--cpus", "1.5"}
	egress := []string{"--name", r.name + "-egress", "--user", "65534:65534", "--read-only", "--add-host", "site.test:" + r.far,
		"--network", "name=" + r.name + "-out,ip=" + r.outside + "3", "--network", "name=" + r.name + "-in,ip=" + r.inside + "3"}
	browser := append(r.sockets(), "--name", r.name+"-browser", "--network", "name="+r.name+"-in,ip="+r.inside+"2")
	for _, e := range []string{
		"PROXY=" + proxy, "START_URL=http://site.test:" + sitePort + "/", "NEKO_SERVER_BIND=127.0.0.1:8080",
		"NEKO_SERVER_STATIC=/var/empty", "NEKO_PLUGINS_ENABLED=false", "NEKO_MEMBER_PROVIDER=object", "NEKO_MEMBER_OBJECT_USERS=" + string(users),
		"NEKO_SESSION_LOCKED_CONTROLS=true", "NEKO_SESSION_IMPLICIT_HOSTING=false",
		"NEKO_WEBRTC_TCPMUX=" + viewPort, "NEKO_WEBRTC_NAT1TO1=" + r.outside + "4", "NEKO_WEBRTC_EPR=",
		// With no server at all, Neko takes a public one of Google and sends the viewers there too.
		`NEKO_WEBRTC_ICESERVERS_FRONTEND=[{"urls":["stun:127.0.0.1:9"]}]`,
	} {
		browser = append(browser, "-e", e)
	}
	r.run(
		container{First: string(first) + "\n", Args: slices.Concat(egress, limits, []string{image, "kelso-browser-egress"})},
		container{Args: slices.Concat(browser, limits, []string{image, "kelso-browser-init", "-user", uid,
			"-relay", "/run/kelso/cdp.sock=9222", "-relay", "/run/kelso/neko.sock=8080", "-relay", "/run/kelso/view.sock=" + r.inside + "2:" + viewPort,
			"--", "start-browser"})},
	)
	r.until(30*time.Second, "the proxy runs", func() bool { return r.alive("-egress") })
	r.ip("-egress", "route", "add", r.far, "via", r.outside+"4")
	broken = true
	r.until(60*time.Second, "the page is open", func() bool {
		r.site.mu.Lock()
		defer r.site.mu.Unlock()
		return time.Since(r.site.beat) < time.Second && r.site.open == 1
	})
	broken = false
	return r
}

// ip changes the network of a container from outside, so that the container itself needs no right to.
func (r *running) ip(which string, args ...string) {
	r.Helper()
	docker(r.T, slices.Concat([]string{"run", "--rm", "--name", r.name + "-ip", "--network", "container:" + r.name + which,
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--memory", "50m", "--cpus", "0.5", image, "ip"}, args)...)
}

func (r *running) door(name string) string { return filepath.Join(r.dir, "doors", name) }

// doors starts the container through which the others reach the site, the viewers' page and the picture. It ends with
// the test, because then its input does.
func (r *running) doors() {
	r.Helper()
	cmd := exec.Command("docker", "run", "-i", "--rm", "--name", r.name+"-doors", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--network", "name="+r.name+"-out,ip="+r.outside+"4", "-v", filepath.Join(r.dir, "doors")+":/run/doors",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "100", "--memory", "200m", "--cpus", "0.5",
		image, "start-doors", sitePort+"=site", viewerPort+"=viewer", viewPort+"=view")
	in, err := cmd.StdinPipe()
	if err != nil {
		r.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		r.Fatal(err)
	}
	r.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	r.until(30*time.Second, "the doors are open", func() bool {
		return r.reaches("-doors", "0", r.outside+"4/"+sitePort)
	})
	r.ip("-doors", "address", "add", r.far+"/32", "dev", "lo")
}

// reaches says whether a container can open a connection.
func (r *running) reaches(which, user, to string) bool {
	return exec.Command("docker", "exec", "-u", user, r.name+which, "timeout", "4", "bash", "-c", "exec 3<>/dev/tcp/"+to).Run() == nil
}

var watcher = map[string]any{"can_login": true, "can_connect": true, "can_watch": true, "can_host": true}

// sockets are the arguments that share a directory of this process with a container, but not with the browser's user in it.
func (r *running) sockets() []string {
	dir := filepath.Join(r.dir, "run")
	_ = os.Mkdir(dir, 0o700)
	if err := os.Chmod(dir, 0o770|os.ModeSetgid); err != nil {
		r.Fatal(err)
	}
	return []string{"-v", dir + ":/run/kelso", "--group-add", fmt.Sprint(os.Getgid()), "--cap-add", "SETUID", "--cap-add", "SETGID"}
}

func (r *running) run(cs ...container) {
	r.Helper()
	for i := range cs {
		cs[i].Log = filepath.Join(r.dir, fmt.Sprintf("%d.log", i))
	}
	plan, _ := json.Marshal(cs)
	r.daemon = exec.Command(os.Args[0])
	r.daemon.Env = append(os.Environ(), asHost+"="+string(plan))
	r.daemon.Stderr = os.Stderr
	if err := r.daemon.Start(); err != nil {
		r.Fatal(err)
	}
}

func (r *running) clean() {
	if r.Failed() {
		out, _ := r.in("0", "tail -c 3000 /tmp/chromium.log; curl -sS -m 3 --socks5-hostname "+r.inside+"3:3128 http://site.test:"+sitePort+"/beat 2>&1; ps -eo user,pid,args | cut -c1-150")
		r.Logf("in the browser's container:\n%s", out)
	}
	if r.daemon != nil {
		_ = r.daemon.Process.Kill()
		_ = r.daemon.Wait()
	}
	if r.Failed() {
		for i := range 2 {
			b, _ := os.ReadFile(filepath.Join(r.dir, fmt.Sprintf("%d.log", i)))
			r.Logf("log %d:\n%s", i, b[max(0, len(b)-4000):])
		}
	}
	for _, c := range []string{"-egress", "-browser", "-people", "-doors", "-ip"} {
		_ = exec.Command("docker", "rm", "-f", r.name+c).Run()
	}
	for _, n := range []string{"-in", "-out"} {
		_ = exec.Command("docker", "network", "rm", r.name+n).Run()
	}
}

func (r *running) until(limit time.Duration, what string, ok func() bool) {
	r.Helper()
	for end := time.Now().Add(limit); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			r.Fatalf("never happened: %s", what)
		}
	}
}

func (r *running) alive(which string) bool {
	return exec.Command("docker", "inspect", r.name+which).Run() == nil
}

// in runs a command in the browser's container.
func (r *running) in(user, script string) (string, error) {
	args := []string{"exec", "-u", "0", r.name + "-browser", "timeout", "5"}
	if user != "0" {
		// Not `docker exec -u`: that adds the group of the sockets, which the browser doesn't have.
		args = append(args, "setpriv", "--reuid", user, "--regid", user, "--clear-groups")
	}
	out, err := exec.Command("docker", append(args, "bash", "-c", script)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// The browser reaches the allowed host and nothing else, whoever asks in its container.
func TestNoWayAround(t *testing.T) {
	r := start(t)
	// The checks below act as this user. The browser itself must have no more than that.
	const rights = "Uid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nGroups:\t \n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1"
	const show = "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):' /proc/"
	for _, who := range []string{"$(pgrep -o chromium)", "self"} {
		if out, err := r.in(uid, show+who+"/status"); err != nil || out != rights {
			t.Errorf("the rights of %s: %v\n%q", who, err, out)
		}
	}
	other, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, port, _ := net.SplitHostPort(other.Addr().String())
	machine := docker(t, "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}")
	refused := map[string]string{
		"the machine":                   machine + "/" + port,
		"the machine in its network":    r.inside + "1/" + port,
		"the machine outside":           r.outside + "1/" + port,
		"the site without the proxy":    r.far + "/" + sitePort,
		"the site's container":          r.outside + "4/" + sitePort,
		"the viewers without the proxy": r.outside + "4/" + viewPort,
		"another port of the proxy":     r.inside + "3/22",
		"the internet":                  "1.1.1.1/443",
		"a name":                        "site.test/" + sitePort,
	}
	// What the proxy's container can't reach either says nothing about the walls.
	for name, to := range refused {
		if !r.reaches("-egress", "65534", to) {
			t.Logf("not shown by this run, the proxy has no way there either: %s", name)
			if name == "the site without the proxy" {
				t.Error("the control must work at least for the site")
			}
		}
	}
	// Whatever its firewall does: the machine has no address in the browser's network.
	own, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range own {
		if strings.HasPrefix(a.String(), r.inside) {
			t.Errorf("the machine is in the browser's network, as %s", a)
		}
	}
	if log, _ := os.ReadFile(filepath.Join(r.dir, "1.log")); !bytes.Contains(log, []byte("webrtc starting")) || bytes.Contains(log, []byte("google")) {
		t.Error("Neko uses a public STUN server, or its log says nothing about it")
	}
	for _, user := range []string{uid, "0"} {
		if out, err := r.in(user, "curl -sS -m 4 --socks5-hostname "+r.inside+"3:3128 http://site.test:"+sitePort+"/beat"); err != nil {
			t.Errorf("the allowed host: %v, %s", err, out)
		}
		if out, err := r.in(user, "awk 'NR > 1 && $2 == \"00000000\"' /proc/net/route; grep -v ' lo$' /proc/net/if_inet6; true"); err != nil || out != "" {
			t.Errorf("a default route or an IPv6 address: %v\n%s", err, out)
		}
		for name, to := range refused {
			if r.reaches("-browser", user, to) {
				t.Errorf("user %s reaches %s", user, name)
			}
		}
		for _, to := range []string{machine + ":" + port, r.outside + "4:" + sitePort, "169.254.169.254:80", "example.com:443", r.inside + "2:8080", "127.0.0.1:8080"} {
			// 97: the proxy said no.
			if out, err := r.in(user, "curl -sS -m 4 --socks5-hostname "+r.inside+"3:3128 http://"+to+"/"); err == nil || !strings.Contains(err.Error(), "97") {
				t.Errorf("user %s, %s through the proxy: %v, %s", user, to, err, out)
			}
		}
		if out, err := r.in(user, "getent hosts example.com"); err == nil {
			t.Errorf("a name resolves: %s", out)
		}
	}
}

// Nothing the browser can do keeps it alive. Its daemon hangs, and each keeper of the deadline does its part although
// the other one is frozen.
func TestEndsWhenTheDaemonHangs(t *testing.T) {
	for _, frozen := range []string{"", "-egress", "-browser"} {
		t.Run("frozen"+frozen, func(t *testing.T) {
			r := start(t)
			_, _ = r.in(uid, "for s in $(seq 1 64); do kill -$s 1; done; true")
			if out, err := r.in(uid, "ls /proc/1/fd/ || echo 9999999999999999 > /proc/1/fd/0"); err == nil {
				t.Errorf("the browser reaches the input of the first process: %s", out)
			}
			if out, err := r.in(uid, "ls /run/kelso"); err == nil {
				t.Errorf("the browser reaches the daemon's sockets: %s", out)
			}
			if !r.alive("-browser") {
				t.Fatal("the container ended early")
			}
			if err := r.daemon.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			end := time.Now().Add(lease)
			if frozen != "" {
				docker(t, "pause", r.name+frozen)
			}
			// Without this, a session that ended for another reason would look like one that kept its deadline.
			time.Sleep(time.Until(end.Add(-lease / 2)))
			for _, c := range []string{"-egress", "-browser"} {
				if !r.alive(c) {
					t.Fatalf("%s ended long before the deadline", c)
				}
			}
			r.ended(end, frozen)
			if early := end.Sub(r.site.last()); frozen == "" && early > lease/4 {
				t.Errorf("the page stopped %v before the deadline", early)
			}
		})
	}
}

// ended checks that the way out is cut and the container gone by end, with a little time for Docker to clean up.
func (r *running) ended(end time.Time, frozen string) {
	r.Helper()
	const slack = 2 * time.Second
	if frozen != "-egress" {
		r.until(time.Until(end)+slack, "the open connection is cut", func() bool { r.site.mu.Lock(); defer r.site.mu.Unlock(); return r.site.open == 0 })
		r.until(time.Until(end)+10*time.Second, "the proxy is gone", func() bool { return !r.alive("-egress") })
	}
	if frozen != "-browser" {
		r.until(time.Until(end)+10*time.Second, "the browser is gone", func() bool { return !r.alive("-browser") })
	}
	r.site.mu.Lock()
	defer r.site.mu.Unlock()
	if r.site.beat.After(end.Add(slack)) {
		r.Errorf("the page reached its host %v after the end", r.site.beat.Sub(end))
	}
	r.Logf("last request %v before the deadline", end.Sub(r.site.beat).Round(time.Millisecond))
}

// Killed, not hung: nobody holds the input any more, so nothing waits for the deadline.
func TestEndsWhenTheDaemonIsKilled(t *testing.T) {
	r := start(t)
	if err := r.daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	r.ended(at.Add(lease), "")
	took := time.Since(at).Round(time.Millisecond)
	t.Logf("all gone %v after the daemon was killed", took)
	// Far more than Docker needs to clean up, and far less than what is left of the lease.
	if took > lease/3 {
		t.Errorf("the end waited for the deadline: %v", took)
	}
}

// page is a page of a browser, driven over CDP.
type page struct {
	*testing.T
	c  *websocket.Conn
	id int
}

func unixClient(socket string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

func (r *running) page(socket string) *page {
	r.Helper()
	hc := unixClient(socket)
	var tabs []struct {
		Type string
		URL  string `json:"webSocketDebuggerUrl"`
	}
	r.until(60*time.Second, "the browser answers", func() bool {
		resp, err := hc.Get("http://127.0.0.1:9222/json/list")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return json.NewDecoder(resp.Body).Decode(&tabs) == nil && len(tabs) > 0
	})
	for _, tab := range tabs {
		if tab.Type == "page" {
			c, _, err := websocket.Dial(r.Context(), tab.URL, &websocket.DialOptions{HTTPClient: hc})
			if err != nil {
				r.Fatal(err)
			}
			c.SetReadLimit(-1)
			r.Cleanup(func() { _ = c.CloseNow() })
			return &page{T: r.T, c: c}
		}
	}
	r.Fatal("no page")
	return nil
}

func (p *page) call(method string, params map[string]any) json.RawMessage {
	p.Helper()
	ctx, cancel := context.WithTimeout(p.Context(), 30*time.Second)
	defer cancel()
	p.id++
	if err := wsjson.Write(ctx, p.c, map[string]any{"id": p.id, "method": method, "params": params}); err != nil {
		p.Fatal(err)
	}
	for {
		var m struct {
			ID     int
			Result json.RawMessage
			Error  any
		}
		if err := wsjson.Read(ctx, p.c, &m); err != nil {
			p.Fatalf("%s: %v", method, err)
		}
		if m.ID == p.id {
			if m.Error != nil {
				p.Fatalf("%s: %v", method, m.Error)
			}
			return m.Result
		}
	}
}

// js runs a script and decodes what it returns.
func (p *page) js(into any, script string, args ...any) {
	p.Helper()
	var out struct {
		Result           struct{ Value json.RawMessage }
		ExceptionDetails json.RawMessage
	}
	raw := p.call("Runtime.evaluate", map[string]any{"expression": fmt.Sprintf(script, args...), "awaitPromise": true, "returnByValue": true})
	if err := json.Unmarshal(raw, &out); err != nil || out.ExceptionDetails != nil {
		p.Fatalf("%s: %v %s", fmt.Sprintf(script, args...), err, out.ExceptionDetails)
	}
	if into != nil {
		if err := json.Unmarshal(out.Result.Value, into); err != nil {
			p.Fatalf("%s: %v in %s", script, err, raw)
		}
	}
}

type look struct {
	Frames, Sound, Signals int
	Answered               bool
	Media, Input           string
	Name                   string // how the picture's connection names itself in its first message (the ICE ufrag)
}

func (p *page) look(who string) (l look) {
	p.Helper()
	p.js(&l, "look(%q)", who)
	return l
}

// neko stands in front of Neko like kelso-browserd: pages and signals on one port, the picture on another one.
type neko struct {
	client *http.Client
	token  string

	mu     sync.Mutex
	views  map[net.Conn]string // the first message of each picture connection
	ended  []string            // the names whose connections are refused
	held   chan struct{}       // when set, new picture connections wait for it
	url    string
	waited int
}

func (r *running) neko() *neko {
	r.Helper()
	n := &neko{views: map[net.Conn]string{}, client: unixClient(filepath.Join(r.dir, "run", "neko.sock"))}
	proxy := &httputil.ReverseProxy{Transport: n.client.Transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(&url.URL{Scheme: "http", Host: pr.In.Host})
		pr.Out.Host = pr.In.Host
	}}
	mux := http.NewServeMux()
	mux.Handle("/api/", proxy)
	mux.HandleFunc("/viewer", func(w http.ResponseWriter, q *http.Request) { http.ServeFile(w, q, "testdata/viewer.html") })
	serve(r.T, r.door("viewer"), mux)
	n.url = "http://" + r.outside + "4:" + viewerPort

	media := listen(r.T, r.door("view"))
	go func() {
		for {
			c, err := media.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hello := make([]byte, 2)
				if _, err := io.ReadFull(c, hello); err != nil {
					return
				}
				hello = append(hello, make([]byte, int(hello[0])<<8|int(hello[1]))...)
				if _, err := io.ReadFull(c, hello[2:]); err != nil {
					return
				}
				n.mu.Lock()
				if slices.ContainsFunc(n.ended, func(name string) bool { return named(string(hello), name) }) {
					n.mu.Unlock()
					return
				}
				n.views[c] = string(hello)
				held := n.held
				if held != nil {
					n.waited++
				}
				n.mu.Unlock()
				if held != nil {
					<-held
				}
				b, err := net.Dial("unix", filepath.Join(r.dir, "run", "view.sock"))
				if err != nil {
					return
				}
				defer b.Close()
				if _, err := b.Write(hello); err != nil {
					return
				}
				go func() { _, _ = io.Copy(b, c); _ = b.Close() }()
				_, _ = io.Copy(c, b)
			}()
		}
	}()
	r.until(60*time.Second, "Neko lets the keeper in", func() bool {
		resp, err := n.client.Post("http://neko/api/login", "application/json", strings.NewReader(`{"username":"`+admin+`","password":"p"}`))
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var l struct{ Token string }
		_ = json.NewDecoder(resp.Body).Decode(&l)
		n.token = l.Token
		return n.token != ""
	})
	return n
}

// named reports whether a first message, a STUN binding request, comes from this viewer: its user name is
// "Neko's name:the viewer's name".
func named(hello, name string) bool { return name != "" && strings.Contains(hello, ":"+name) }

// end closes a viewer's picture for good.
func (n *neko) end(name string) (closed int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ended = append(n.ended, name)
	for c, hello := range n.views {
		if named(hello, name) {
			_ = c.Close()
			closed++
		}
	}
	return closed
}

func (r *running) admin(n *neko, method, path string) {
	r.Helper()
	req, _ := http.NewRequestWithContext(r.Context(), method, "http://neko/api"+path, bytes.NewReader(nil))
	req.Header.Set("Authorization", "Bearer "+n.token)
	resp, err := n.client.Do(req)
	if err != nil {
		r.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		r.Fatalf("%s %s: %s %s", method, path, resp.Status, b)
	}
}

// people starts a second browser, for the people who watch.
func (r *running) people(n *neko) *page {
	r.Helper()
	dir := filepath.Join(r.dir, "people")
	_ = os.Mkdir(dir, 0o700)
	if err := os.Chmod(dir, 0o770|os.ModeSetgid); err != nil {
		r.Fatal(err)
	}
	cmd := exec.Command("docker", "run", "-i", "--rm", "--name", r.name+"-people", "--network", r.name+"-out", "-v", dir+":/run/kelso", "--group-add", fmt.Sprint(os.Getgid()),
		"--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges", "--pids-limit", "400",
		"--memory", "1g", "--memory-swap", "1g", "--cpus", "1.5", image, "kelso-browser-init", "-user", uid, "-relay", "/run/kelso/cdp.sock=9222", "--", "start-viewer")
	in, err := cmd.StdinPipe()
	if err != nil {
		r.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		r.Fatal(err)
	}
	stop := make(chan struct{})
	r.Cleanup(func() { close(stop); _ = in.Close(); _ = cmd.Wait() })
	go func() {
		for {
			_ = deadline.Send(in, deadline.Now()+time.Minute)
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Second):
			}
		}
	}()
	p := r.page(filepath.Join(dir, "cdp.sock"))
	p.call("Page.navigate", map[string]any{"url": n.url + "/viewer"})
	r.until(30*time.Second, "the viewers' page is open", func() bool {
		var ready bool
		p.js(&ready, "typeof watch === 'function'")
		return ready
	})
	return p
}

// types lets people type, everybody a key of their own, and returns what arrived.
func (r *running) types(p *page, who map[string]string) string {
	r.Helper()
	time.Sleep(300 * time.Millisecond)
	_ = r.site.keys()
	for range 3 {
		for name, key := range who {
			p.js(nil, "type(%q, %q)", name, key)
		}
	}
	time.Sleep(time.Second)
	return r.site.keys()
}

// One person types, nobody else, and one who is ended sees, hears and types nothing any more while the other goes on.
func TestViewers(t *testing.T) {
	r := start(t)
	n := r.neko()
	p := r.people(n)
	both := map[string]string{"ann": "a", "bob": "b"}
	for name := range maps.Keys(both) {
		p.js(nil, "watch(%q, 'p')", name)
	}
	sees := func(name string) func() bool {
		before := p.look(name)
		return func() bool {
			l := p.look(name)
			return l.Media == "connected" && l.Input == "open" && l.Frames > before.Frames && l.Sound > before.Sound
		}
	}
	for name := range both {
		r.until(30*time.Second, name+" sees and hears", sees(name))
	}

	if got := r.types(p, both); got != "" {
		t.Errorf("nobody has control, but %q arrived", got)
	}
	for _, turn := range []struct{ name, key, other string }{{"ann", "a", "bob"}, {"bob", "b", "ann"}, {"ann", "a", "bob"}} {
		r.admin(n, http.MethodPost, "/room/control/give/"+turn.name)
		if got := r.types(p, both); strings.Trim(got, turn.key) != "" || got == "" {
			t.Errorf("%s has control, but %q arrived", turn.name, got)
		}
		var codes []int
		p.js(&codes, "grab(%q)", turn.other)
		if got := r.types(p, both); strings.Trim(got, turn.key) != "" || got == "" {
			t.Errorf("%s has control and %s grabs it (%v), %q arrived", turn.name, turn.other, codes, got)
		}
	}

	// The one in control is ended.
	r.admin(n, http.MethodDelete, "/sessions/ann")
	r.until(10*time.Second, "ann's connections are closed", func() bool {
		l := p.look("ann")
		return l.Signals == 3 && l.Input == "closed" && l.Media != "connected"
	})
	ann := p.look("ann")
	if got := r.types(p, both); got != "" {
		t.Errorf("after the one in control was ended, %q arrived", got)
	}
	if now := p.look("ann"); now.Frames != ann.Frames || now.Sound != ann.Sound {
		t.Errorf("ann still sees or hears: %+v, then %+v", ann, now)
	}
	r.until(10*time.Second, "bob goes on", sees("bob"))
	var code int
	if p.js(&code, "call('ann', 'GET', '/api/whoami')"); code != http.StatusUnauthorized {
		t.Errorf("ann's token still answers %d", code)
	}
}

// Bob is ended while his picture is still connecting. Neko forgets such a connection without closing it, so whoever
// stands in front of it has to close it.
func TestEndedWhileConnecting(t *testing.T) {
	r := start(t)
	n := r.neko()
	p := r.people(n)
	held := make(chan struct{})
	n.mu.Lock()
	n.held = held
	n.mu.Unlock()
	// Ann isn't ended: she shows that a picture that waited this long still comes.
	for _, name := range []string{"ann", "bob"} {
		p.js(nil, "watch(%q, 'p')", name)
	}
	r.until(30*time.Second, "both pictures are connecting", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.waited > 1 && p.look("ann").Answered && p.look("bob").Answered
	})
	r.admin(n, http.MethodDelete, "/sessions/bob")
	r.until(10*time.Second, "bob's signals are closed", func() bool { return p.look("bob").Signals == 3 })
	close(held)
	r.until(30*time.Second, "ann sees", func() bool { return p.look("ann").Frames > 0 })
	// Picture and sound have to be running, or closing the connection below would show nothing. When this fails with a
	// newer Neko, it may close such a connection itself by now.
	var l look
	r.until(30*time.Second, "Neko alone shows bob the picture although he was ended", func() bool {
		before := l
		l = p.look("bob")
		return before.Frames > 0 && l.Frames > before.Frames && before.Sound > 0 && l.Sound > before.Sound
	})
	t.Logf("ended while connecting, bob then has: %+v", l)
	closed := n.end(l.Name)
	time.Sleep(time.Second)
	before, ann := p.look("bob"), p.look("ann")
	time.Sleep(5 * time.Second)
	if now := p.look("bob"); closed == 0 || now.Frames != before.Frames || now.Sound != before.Sound {
		t.Errorf("%d connections closed, and bob still sees or hears: %+v, then %+v", closed, before, now)
	}
	if now := p.look("ann"); now.Frames == ann.Frames {
		t.Errorf("ann's picture stopped too: %+v", now)
	}
	if got := r.types(p, map[string]string{"bob": "b"}); got != "" {
		t.Errorf("an ended viewer typed %q", got)
	}
}
