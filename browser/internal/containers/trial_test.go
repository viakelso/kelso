//go:build kelso_container

// The walls of a browser session, tried with real containers, a real Chromium and a real Neko (38 Leases, The container,
// The way out, The live view): `make browser-container`. It needs Docker 28 or later and about 4 GB of memory, and isn't
// part of `make check`.
//
// The stand-in for kelso-browserd is this test binary, started again as a process of its own, so that it can be killed.
package containers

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
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/backend/backendtest"
	"viakelso.com/kelso/browser/internal/deadline"
)

const (
	lease  = 25 * time.Second // the start has to fit into the first one
	asHost = "KELSO_TEST_BROWSERD"
	memory = 1500 << 20
)

func TestMain(m *testing.M) {
	if p := os.Getenv(asHost); p != "" {
		browserd(p)
		return
	}
	os.Exit(m.Run())
}

// plan is what the stand-in for kelso-browserd gets, started what it answers.
type (
	plan struct {
		Name, Image, Dir, Log, Far string
		Site                       string // nothing is allowed without it
	}
	started struct {
		Session, Password string
		Sandbox           bool
	}
)

func (p plan) config(log io.Writer) Config {
	return Config{Name: p.Name, Image: p.Image, Dir: p.Dir, Memory: memory, Log: log, Private: []string{"site.test"},
		View: netip.AddrPortFrom(netip.MustParseAddr(p.Far), viewPort), proxyArgs: []string{"--add-host", "site.test:" + p.Far, "-e", "KELSO_TRACE=1"}}
}

// browserd starts a browser and prolongs its lease every second.
func browserd(raw string) {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	var p plan
	check(json.Unmarshal([]byte(raw), &p))
	log, err := os.Create(p.Log)
	check(err)
	b, err := Open(context.Background(), p.config(log))
	check(err)
	br, err := b.Start(context.Background(), backend.Spec{Profile: "p", Hosts: []string{p.Site}, Until: deadline.Now() + lease})
	check(err)
	check(json.NewEncoder(os.Stdout).Encode(started{Session: br.(*session).name, Password: br.(*session).password, Sandbox: b.Sandbox()}))
	for ; ; time.Sleep(time.Second) {
		_ = br.Move(deadline.Now() + lease)
	}
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// images builds the image and the one with the tools of the trial, once per run of the tests.
var images = sync.OnceValue(func() error {
	for _, c := range [][]string{
		{"../../../scripts/browser-image.sh", shipped, shipped + "-worker"},
		{"docker", "build", "-q", "--build-arg", "IMAGE=" + shipped, "-t", tools, "testdata"},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%w\n%s", err, out)
		}
	}
	return nil
})

const (
	shipped = "kelso-browser-trial"
	tools   = "kelso-browser-trial-tools"
)

// site is the one host the browser may reach.
type site struct {
	mu    sync.Mutex
	typed []string
	beat  time.Time // the last request of the page
	flood int       // downloads that never end
	open  int       // connections that are held open
	said  []string  // what the site and the page say about the end of one, for a failed TestLimits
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
			new WebSocket('ws://' + location.host + '/hold').onclose = e => fetch('/lost?code=' + e.code + '&clean=' + e.wasClean + '&visible=' + document.visibilityState);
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
	mux.HandleFunc("/lost", func(_ http.ResponseWriter, r *http.Request) { s.say("the page: closed, %s", r.URL.RawQuery) })
	mux.HandleFunc("/flood", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.flood++
		s.mu.Unlock()
		for b := make([]byte, 64<<10); ; {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.open++
		s.mu.Unlock()
		_, _, err = c.Read(context.Background())
		s.say("the site: %v", err)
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

func (s *site) say(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.said = append(s.said, time.Now().UTC().Format("15:04:05.000 ")+fmt.Sprintf(format, args...))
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
	started
	name   string // of the browser host, and the start of the trial's own names
	site   *site
	proxy  string // the proxy's address in the browser's network
	gate   string // the doors' address in the proxy's network
	far    string // the site's address, in none of the proxy's networks: it refuses those, whatever is allowed
	daemon *exec.Cmd
	dir    string
}

// The ports of the container "doors", behind which the test itself is.
const (
	sitePort   = "8000"
	viewerPort = "8001"
	viewPort   = 8002
)

// broken is set when a session didn't start: the next ones wouldn't either.
var broken bool

// prepare builds the images and starts the site. Nothing else runs yet.
func prepare(t *testing.T) *running {
	t.Helper()
	if broken {
		t.Fatal("an earlier session didn't start")
	}
	if err := images(); err != nil {
		t.Fatal(err)
	}
	n := rand.Text()[:6]
	r := &running{T: t, name: "trial-" + strings.ToLower(n), dir: t.TempDir(), far: fmt.Sprintf("10.215.%d.%d", n[0], n[1])}
	for _, d := range []string{"doors", "run"} {
		if err := os.Mkdir(filepath.Join(r.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.site = newSite(t, r.door("site"))
	t.Cleanup(r.clean)
	return r
}

func (r *running) plan(image string) plan {
	return plan{Name: r.name, Image: image, Dir: filepath.Join(r.dir, "run"), Log: filepath.Join(r.dir, "log"), Far: r.far, Site: "site.test:" + sitePort}
}

func start(t *testing.T) *running {
	t.Helper()
	r := prepare(t)
	raw, _ := json.Marshal(r.plan(tools))
	r.daemon = exec.Command(os.Args[0])
	r.daemon.Env = append(os.Environ(), asHost+"="+string(raw))
	r.daemon.Stderr = os.Stderr
	out, err := r.daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.daemon.Start(); err != nil {
		t.Fatal(err)
	}
	broken = true
	at := time.Now()
	if err := json.NewDecoder(out).Decode(&r.started); err != nil {
		t.Fatalf("the browser didn't start: %v", err)
	}
	t.Logf("started after %v, Chromium's own sandbox: %v", time.Since(at).Round(time.Millisecond), r.Sandbox)
	r.connect(r.Session)
	r.proxy = r.address("-egress", r.Session+"-in")
	p := r.page(r.socket(backend.CDP))
	if !p.Go("http://site.test:" + sitePort + "/") {
		t.Fatal("the browser doesn't reach the site")
	}
	p.Call("Page.bringToFront", nil) // the keys go to the page, not to the address bar
	r.until(30*time.Second, "the page is open", func() bool {
		r.site.mu.Lock()
		defer r.site.mu.Unlock()
		return time.Since(r.site.beat) < time.Second && r.site.open == 1
	})
	broken = false
	return r
}

// socket is a door of the browser, without asking its backend.
func (r *running) socket(door backend.Door) string {
	return filepath.Join(r.dir, "run", r.name, strings.TrimPrefix(r.Session, "kelso-browser-"+r.name+"-"), string(door))
}

// connect shows a session's proxy the way to the site.
func (r *running) connect(session string) {
	r.Helper()
	if r.gate == "" {
		r.doors()
	}
	r.Session = session
	r.ip("-egress", "route", "add", r.far, "via", r.gate)
}

func (r *running) outside() string { return "kelso-browser-" + r.name + "-out" }

// full is a container's name: the session's two, or one of the trial.
func (r *running) full(which string) string {
	if which == "-egress" || which == "-browser" {
		return r.Session + which
	}
	return r.name + which
}

func (r *running) address(which, network string) string {
	r.Helper()
	return run(r.T, "inspect", "-f", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, r.full(which))
}

// ip changes the network of a container from outside, so that the container itself needs no right to.
func (r *running) ip(which string, args ...string) {
	r.Helper()
	run(r.T, slices.Concat([]string{"run", "--rm", "--name", r.name + "-ip", "--network", "container:" + r.full(which),
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--memory", "50m", "--cpus", "0.5", tools, "ip"}, args)...)
}

func (r *running) door(name string) string { return filepath.Join(r.dir, "doors", name) }

// doors starts the container through which the others reach the site, the viewers' page and the picture. It ends with
// the test, because then its input does.
func (r *running) doors() {
	r.Helper()
	cmd := exec.Command("docker", "run", "-i", "--rm", "--name", r.name+"-doors", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--network", r.outside(), "-v", filepath.Join(r.dir, "doors")+":/run/doors",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "2000", "--memory", "1g", "--cpus", "1.5",
		tools, "start-doors", sitePort+"=site", viewerPort+"=viewer", fmt.Sprint(viewPort)+"=view")
	in, err := cmd.StdinPipe()
	if err != nil {
		r.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		r.Fatal(err)
	}
	r.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	r.until(30*time.Second, "the doors are open", func() bool {
		return r.reaches("-doors", "0", "127.0.0.1/"+sitePort)
	})
	r.gate = r.address("-doors", r.outside())
	r.ip("-doors", "address", "add", r.far+"/32", "dev", "lo")
}

// reaches says whether a container can open a connection.
func (r *running) reaches(which, user, to string) bool {
	return exec.Command("docker", "exec", "-u", user, r.full(which), "timeout", "4", "bash", "-c", "exec 3<>/dev/tcp/"+to).Run() == nil
}

var watcher = map[string]any{"can_login": true, "can_connect": true, "can_watch": true, "can_host": true}

func (r *running) clean() {
	if r.Failed() && r.Session != "" {
		out, _ := r.in("0", "ps -eo user,pid,args | cut -c1-150")
		r.Logf("in the browser's container:\n%s", out)
	}
	if r.daemon != nil {
		_ = r.daemon.Process.Kill()
		_ = r.daemon.Wait()
	}
	if r.Failed() {
		b, _ := os.ReadFile(filepath.Join(r.dir, "log"))
		r.Logf("log:\n%s", b[max(0, len(b)-6000):])
	}
	for _, c := range []string{"-people", "-doors", "-ip", "-load"} {
		_ = exec.Command("docker", "rm", "-f", r.name+c).Run()
	}
	b := Backend{cfg: Config{Name: r.name}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := b.remove(ctx, hostLabel+"="+r.name); err != nil {
		r.Error(err)
	}
	volumes, err := docker(ctx, "volume", "ls", "-q", "--filter", "label="+hostLabel+"="+r.name)
	if err == nil && volumes != "" {
		_, err = docker(ctx, append([]string{"volume", "rm"}, strings.Fields(volumes)...)...)
	}
	if err != nil {
		r.Error(err)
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
	return exec.Command("docker", "inspect", r.full(which)).Run() == nil
}

// in runs a command in the browser's container.
func (r *running) in(user, script string) (string, error) {
	args := []string{"exec", "-u", "0", r.full("-browser"), "timeout", "5"}
	if user != "0" {
		// Not `docker exec -u`: that adds the group of the sockets, which the browser doesn't have.
		args = append(args, "setpriv", "--reuid", user, "--regid", user, "--clear-groups")
	}
	out, err := exec.Command("docker", append(args, "bash", "-c", script)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// What every backend must do, with the image as it is shipped.
func TestBackend(t *testing.T) {
	r := prepare(t)
	backendtest.Run(t, backendtest.Setup{
		Site: "site.test:" + sitePort,
		Open: func(t *testing.T) backend.Backend {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			b, err := Open(ctx, r.plan(shipped).config(nil))
			if err != nil {
				t.Fatal(err)
			}
			if r.gate == "" {
				r.doors()
			}
			return b
		},
		Connect: func(t *testing.T, b backend.Browser) {
			at := *r
			at.T = t
			at.connect(b.(*session).name)
		},
	})
	left := run(t, "ps", "-aq", "--filter", "label="+sessionLabel, "--filter", "label="+hostLabel+"="+r.name) +
		run(t, "network", "ls", "-q", "--filter", "label="+sessionLabel, "--filter", "label="+hostLabel+"="+r.name)
	if files, err := os.ReadDir(filepath.Join(r.dir, "run", r.name)); left != "" || err != nil || len(files) != 1 || files[0].Name() != "seccomp.json" {
		t.Errorf("left over: %q, %v, %v", left, files, err)
	}
}

// The limits are what the kernel applies, not only what the command line asks for.
func TestLimits(t *testing.T) {
	r := start(t)
	type inspected struct {
		HostConfig struct {
			PortBindings                 map[string]any
			PublishAllPorts, Privileged  bool
			ReadonlyRootfs               bool
			CapAdd, CapDrop, SecurityOpt []string
			PidMode, IpcMode, UsernsMode string
			Devices                      []any
		}
		Mounts          []struct{ Type, Destination string }
		NetworkSettings struct {
			Ports    map[string][]any
			Networks map[string]any
		}
	}
	for _, c := range []struct {
		which, caps, mounts, networks string
		memory, processes             int
	}{
		{"-browser", "CAP_SETGID CAP_SETUID", "bind:/run/kelso volume:/profile", r.Session + "-in", memory + transferSize, browserProcesses},
		{"-egress", "", "", strings.Join(slices.Sorted(slices.Values([]string{r.outside(), r.Session + "-in"})), " "), proxyMemory, proxyProcesses},
	} {
		raw := run(t, "inspect", r.full(c.which))
		if strings.Contains(raw, r.Password) {
			t.Errorf("%s: inspect shows the keeper's password", c.which)
		}
		var is []inspected
		if err := json.Unmarshal([]byte(raw), &is); err != nil {
			t.Fatal(err)
		}
		h, n := is[0].HostConfig, is[0].NetworkSettings
		var mounts, caps []string
		for _, m := range is[0].Mounts {
			mounts = append(mounts, m.Type+":"+m.Destination)
		}
		for _, name := range h.CapAdd {
			caps = append(caps, "CAP_"+strings.TrimPrefix(name, "CAP_"))
		}
		slices.Sort(mounts)
		slices.Sort(caps)
		if got := strings.Join(mounts, " "); got != c.mounts {
			t.Errorf("%s: mounts %q", c.which, got)
		}
		if got := strings.Join(caps, " "); got != c.caps || !slices.Equal(h.CapDrop, []string{"ALL"}) || h.Privileged || len(h.Devices) > 0 {
			t.Errorf("%s: capabilities %q, dropped %q, privileged %v, devices %v", c.which, got, h.CapDrop, h.Privileged, h.Devices)
		}
		// Docker shows its own seccomp profile as none. The wider one is for Chromium's sandbox alone.
		wider := slices.ContainsFunc(h.SecurityOpt, func(o string) bool { return strings.HasPrefix(o, "seccomp") })
		if wider != (c.which == "-browser" && r.Sandbox) {
			t.Errorf("%s: a seccomp profile of its own: %v", c.which, wider)
		}
		if !slices.Contains(h.SecurityOpt, "no-new-privileges") || !h.ReadonlyRootfs || h.PidMode != "" || h.IpcMode != "private" || h.UsernsMode != "" {
			t.Errorf("%s: %+v", c.which, h)
		}
		for port, to := range n.Ports {
			if len(to) > 0 {
				t.Errorf("%s: port %s is published", c.which, port)
			}
		}
		if len(h.PortBindings) > 0 || h.PublishAllPorts {
			t.Errorf("%s: published ports: %v", c.which, h.PortBindings)
		}
		if got := strings.Join(slices.Sorted(maps.Keys(n.Networks)), " "); got != c.networks {
			t.Errorf("%s: networks %q", c.which, got)
		}
		want := fmt.Sprintf("%d\n0\n%d\n%d00000 100000", c.memory, c.processes, min(2, runtime.NumCPU()))
		if got := run(t, "exec", r.full(c.which), "sh", "-c", "cd /sys/fs/cgroup && cat memory.max memory.swap.max pids.max cpu.max"); got != want {
			t.Errorf("%s: the kernel's limits are %q, not %q", c.which, got, want)
		}
	}
	const isolated = `true isolated`
	if got := run(t, "network", "inspect", r.Session+"-in", "-f", `{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}`); got != isolated {
		t.Errorf("the browser's network: %q", got)
	}

	// The proxy's own bound of 512 connections isn't one for its memory: it has to live within the container's with all
	// of them busy.
	load := "for i in 1 2 3; do curl -sZ --parallel-immediate --parallel-max 200 --socks5-hostname " + r.proxy + ":" + proxyPort +
		" -o /dev/null 'http://site.test:" + sitePort + "/flood?['$i'001-'$i'200]' & done; wait"
	run(t, "run", "-d", "--rm", "--name", r.name+"-load", "--network", r.Session+"-in", "--cap-drop", "ALL", "--memory", "500m", "--pids-limit", "100",
		"--cpus", "1.5", tools, "bash", "-c", load)
	r.until(60*time.Second, "all connections are busy", func() bool {
		r.site.mu.Lock()
		defer r.site.mu.Unlock()
		return r.site.flood > 500
	})
	for range 10 {
		time.Sleep(time.Second)
		if !r.alive("-egress") {
			t.Fatal("the load ended the proxy")
		}
		if !r.held() {
			break
		}
	}
	t.Log(run(t, "exec", r.full("-egress"), "sh", "-c", "cd /sys/fs/cgroup && echo peak $(cat memory.peak), $(grep -E '^(anon|kernel|sock) ' memory.stat), threads $(cat pids.peak)"))
	if !r.held() {
		_ = exec.Command("docker", "rm", "-f", r.name+"-load").Run() // or its connections fill what the proxy says
		time.Sleep(2 * time.Second)                                  // for the page's word, and the proxy's
		r.site.mu.Lock()
		defer r.site.mu.Unlock()
		b, _ := os.ReadFile(filepath.Join(r.dir, "log"))
		var proxy []string
		for l := range strings.Lines(string(b)) {
			if strings.HasPrefix(l, "kelso-browser-egress:") {
				proxy = append(proxy, l)
			}
		}
		t.Errorf("the page lost its connection under the load (%d open, %d downloads, last request %v ago):\n%s\nthe proxy, first of %d lines:\n%s",
			r.site.open, r.site.flood, time.Since(r.site.beat).Round(time.Millisecond), strings.Join(r.site.said, "\n"),
			len(proxy), strings.Join(proxy[:min(len(proxy), 40)], ""))
	}
}

// held reports whether the page's connection is still the one it opened.
func (r *running) held() bool {
	r.site.mu.Lock()
	defer r.site.mu.Unlock()
	return r.site.open == 1 && len(r.site.said) == 0
}

// Chromium's own sandbox is on, and the profile that lets it is no way to what Docker's default one refuses. The other
// tests show that the walls around the container hold with it. It fails on a host where the sandbox can't work (design 38,
// The container, says what a host needs).
func TestSandbox(t *testing.T) {
	r := start(t)
	if !r.Sandbox {
		t.Fatal("Chromium's sandbox doesn't work on this host")
	}
	// What the kernel says about the process that runs the page: a process namespace within the container's, and a seccomp
	// filter of Chromium's own on top of the container's.
	out, err := r.in("0", `for p in $(pgrep -f '^/usr/lib/chromium/chromium .*--type=renderer'); do echo $(grep -E '^(NSpid|Seccomp_filters):' /proc/$p/status); done`)
	if err != nil || out == "" {
		t.Fatalf("no renderer: %v %s", err, out)
	}
	for line := range strings.Lines(out) {
		var filters int
		ids, rest, _ := strings.Cut(strings.TrimPrefix(line, "NSpid: "), " Seccomp_filters: ")
		if _, err := fmt.Sscan(rest, &filters); err != nil || filters < 2 || len(strings.Fields(ids)) < 2 {
			t.Errorf("a renderer without its sandbox: %s", line)
		}
	}
	p := r.page(r.socket(backend.CDP))
	var says string
	p.Go("chrome://sandbox")
	r.until(10*time.Second, "Chromium says what it has", func() bool {
		p.JS(&says, "document.body ? document.body.innerText : ''")
		return strings.Contains(says, "sandboxed")
	})
	if !strings.Contains(says, "You are adequately sandboxed") {
		t.Errorf("Chromium says: %s", says)
	}

	// Within a user namespace the browser's user has every right the kernel can give it there, so a refusal is the
	// profile's. Without a profile, each of these calls fails for another reason or works.
	numbers := map[string][]int{"amd64": {165, 308, 248, 250, 272, 321, 56}, "arm64": {40, 268, 217, 219, 97, 280, 220}}[runtime.GOARCH]
	if numbers == nil {
		t.Fatalf("no system call numbers for %s", runtime.GOARCH)
	}
	const refused = 1 // EPERM
	script := fmt.Sprintf(`$| = 1; sub try { my $what = shift; my $r = syscall(shift, @_); exit 0 if $what eq "clone" && $r == 0; print $what, " ", $r == -1 ? $! + 0 : 0, "\n" }
		try("mount", %d, 0, 0, 0, 0, 0); try("setns", %d, -1, 0); try("add_key", %d, 0, 0, 0, 0, 0); try("keyctl", %d, 9999, 0, 0, 0, 0);
		my $unshare = %d; try("bpf", %d, 9999, 0, 0); try("io_uring_setup", 425, 0, 0); try("open_tree", 428, -1, 0, 9999); try("AF_ALG", %d, 38, 5, 0);
		try("mounts", $unshare, 0x20000); try("cgroups", $unshare, 0x2000000); try("names", $unshare, 0x4000000); try("ipc", $unshare, 0x8000000);
		try("clone", %d, 0x10020000 | 17, 0, 0, 0, 0);`,
		numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5], map[string]int{"amd64": 41, "arm64": 198}[runtime.GOARCH], numbers[6])
	calls := func(out string) map[string]int {
		m := map[string]int{}
		for line := range strings.Lines(out) {
			var what string
			var errno int
			if _, err := fmt.Sscan(line, &what, &errno); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			m[what] = errno
		}
		if len(m) != 13 {
			t.Fatalf("not every call was tried: %s", out)
		}
		return m
	}
	out, err = r.in(browserUser, "exec unshare --user --map-root-user perl -e '"+script+"'")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	open := calls(run(t, "run", "--rm", "--name", r.name+"-load", "--network", "none", "--user", browserUser, "--cap-drop", "ALL", "--memory", "100m", "--pids-limit", "50",
		"--security-opt", "no-new-privileges", "--security-opt", "seccomp=unconfined", tools, "unshare", "--user", "--map-root-user", "perl", "-e", script))
	shown := 0
	for what, errno := range calls(out) {
		if errno != refused {
			t.Errorf("%s isn't refused in the browser's container: error %d", what, errno)
		}
		if open[what] == refused {
			t.Logf("not shown by this run, the kernel refuses it without a profile too: %s", what)
		} else {
			shown++
		}
	}
	if shown < 8 {
		t.Errorf("only %d refusals are the profile's", shown)
	}
}

// The browser reaches the allowed host and nothing else, whoever asks in its container.
func TestNoWayAround(t *testing.T) {
	r := start(t)
	// The checks below act as this user. The browser itself must have no more than that.
	const rights = "Uid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nGroups:\t \n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1"
	const show = "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):' /proc/"
	for _, who := range []string{"$(pgrep -o chromium)", "self"} {
		if out, err := r.in(browserUser, show+who+"/status"); err != nil || out != rights {
			t.Errorf("the rights of %s: %v\n%q", who, err, out)
		}
	}
	other, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, port, _ := net.SplitHostPort(other.Addr().String())
	machine := run(t, "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}")
	subnet := netip.MustParsePrefix(run(t, "network", "inspect", r.Session+"-in", "-f", "{{(index .IPAM.Config 0).Subnet}}"))
	gateway := run(t, "network", "inspect", r.outside(), "-f", "{{(index .IPAM.Config 0).Gateway}}")
	refused := map[string]string{
		"the machine":                   machine + "/" + port,
		"the machine in its network":    subnet.Masked().Addr().Next().String() + "/" + port,
		"the machine outside":           gateway + "/" + port,
		"the site without the proxy":    r.far + "/" + sitePort,
		"the site's container":          r.gate + "/" + sitePort,
		"the viewers without the proxy": fmt.Sprintf("%s/%d", r.gate, viewPort),
		"another port of the proxy":     r.proxy + "/22",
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
		if p, err := netip.ParsePrefix(a.String()); err == nil && subnet.Contains(p.Addr()) {
			t.Errorf("the machine is in the browser's network, as %s", a)
		}
	}
	if log, _ := os.ReadFile(filepath.Join(r.dir, "log")); !bytes.Contains(log, []byte("webrtc starting")) || bytes.Contains(log, []byte("google")) {
		t.Error("Neko uses a public STUN server, or its log says nothing about it")
	}
	for _, user := range []string{browserUser, "0"} {
		if out, err := r.in(user, "curl -sS -m 4 --socks5-hostname "+r.proxy+":"+proxyPort+" http://site.test:"+sitePort+"/beat"); err != nil {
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
		for _, to := range []string{machine + ":" + port, r.gate + ":" + sitePort, "169.254.169.254:80", "example.com:443", r.address("-browser", r.Session+"-in") + ":8080", "127.0.0.1:8080"} {
			// 97: the proxy said no.
			if out, err := r.in(user, "curl -sS -m 4 --socks5-hostname "+r.proxy+":"+proxyPort+" http://"+to+"/"); err == nil || !strings.Contains(err.Error(), "97") {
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
			_, _ = r.in(browserUser, "for s in $(seq 1 64); do kill -$s 1; done; true")
			if out, err := r.in(browserUser, "ls /proc/1/fd/ || echo 9999999999999999 > /proc/1/fd/0"); err == nil {
				t.Errorf("the browser reaches the input of the first process: %s", out)
			}
			if out, err := r.in(browserUser, "ls /run/kelso"); err == nil {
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
				run(t, "pause", r.full(frozen))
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

func (r *running) page(socket string) *backendtest.Page {
	r.Helper()
	return backendtest.Open(r.T, func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", socket) })
}

func unixClient(socket string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

type look struct {
	Frames, Sound, Signals int
	Answered               bool
	Media, Input           string
	Name                   string // how the picture's connection names itself in its first message (the ICE ufrag)
}

func lookOf(p *backendtest.Page, who string) (l look) {
	p.Helper()
	p.JS(&l, "look(%q)", who)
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
	n := &neko{views: map[net.Conn]string{}, client: unixClient(r.socket(backend.View))}
	proxy := &httputil.ReverseProxy{Transport: n.client.Transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(&url.URL{Scheme: "http", Host: pr.In.Host})
		pr.Out.Host = pr.In.Host
	}}
	mux := http.NewServeMux()
	mux.Handle("/api/", proxy)
	mux.HandleFunc("/viewer", func(w http.ResponseWriter, q *http.Request) { http.ServeFile(w, q, "testdata/viewer.html") })
	serve(r.T, r.door("viewer"), mux)
	n.url = "http://" + r.far + ":" + viewerPort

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
				b, err := net.Dial("unix", r.socket(backend.Picture))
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
		resp, err := n.client.Post("http://neko/api/login", "application/json", strings.NewReader(`{"username":"`+keeper+`","password":"`+r.Password+`"}`))
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var l struct{ Token string }
		_ = json.NewDecoder(resp.Body).Decode(&l)
		n.token = l.Token
		return n.token != ""
	})
	for _, name := range []string{"ann", "bob"} {
		body, _ := json.Marshal(map[string]any{"username": name, "password": "p", "profile": watcher})
		r.admin(n, http.MethodPost, "/members", body)
	}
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

func (r *running) admin(n *neko, method, path string, body []byte) {
	r.Helper()
	req, _ := http.NewRequestWithContext(r.Context(), method, "http://neko/api"+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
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
func (r *running) people(n *neko) *backendtest.Page {
	r.Helper()
	dir := filepath.Join(r.dir, "people")
	_ = os.Mkdir(dir, 0o700)
	if err := os.Chmod(dir, 0o770|os.ModeSetgid); err != nil {
		r.Fatal(err)
	}
	cmd := exec.Command("docker", "run", "-i", "--rm", "--name", r.name+"-people", "--network", r.outside(), "-v", dir+":/run/kelso", "--group-add", fmt.Sprint(os.Getgid()),
		"--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges", "--pids-limit", "400",
		"--memory", "1g", "--memory-swap", "1g", "--cpus", "1.5", tools, "kelso-browser-init", "-user", browserUser, "-relay", "/run/kelso/cdp.sock=9222", "--", "start-viewer")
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
	r.ip("-people", "route", "add", r.far, "via", r.gate)
	p.Go(n.url + "/viewer")
	r.until(30*time.Second, "the viewers' page is open", func() bool {
		var ready bool
		p.JS(&ready, "typeof watch === 'function'")
		return ready
	})
	return p
}

// types lets people type, everybody a key of their own, and returns what arrived.
func (r *running) types(p *backendtest.Page, who map[string]string) string {
	r.Helper()
	time.Sleep(300 * time.Millisecond)
	_ = r.site.keys()
	for range 3 {
		for name, key := range who {
			p.JS(nil, "type(%q, %q)", name, key)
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
		p.JS(nil, "watch(%q, 'p')", name)
	}
	sees := func(name string) func() bool {
		before := lookOf(p, name)
		return func() bool {
			l := lookOf(p, name)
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
		r.admin(n, http.MethodPost, "/room/control/give/"+turn.name, nil)
		if got := r.types(p, both); strings.Trim(got, turn.key) != "" || got == "" {
			t.Errorf("%s has control, but %q arrived", turn.name, got)
		}
		var codes []int
		p.JS(&codes, "grab(%q)", turn.other)
		if got := r.types(p, both); strings.Trim(got, turn.key) != "" || got == "" {
			t.Errorf("%s has control and %s grabs it (%v), %q arrived", turn.name, turn.other, codes, got)
		}
	}

	// The one in control is ended.
	r.admin(n, http.MethodDelete, "/sessions/ann", nil)
	r.until(10*time.Second, "ann's connections are closed", func() bool {
		l := lookOf(p, "ann")
		return l.Signals == 3 && l.Input == "closed" && l.Media != "connected"
	})
	ann := lookOf(p, "ann")
	if got := r.types(p, both); got != "" {
		t.Errorf("after the one in control was ended, %q arrived", got)
	}
	if now := lookOf(p, "ann"); now.Frames != ann.Frames || now.Sound != ann.Sound {
		t.Errorf("ann still sees or hears: %+v, then %+v", ann, now)
	}
	r.until(10*time.Second, "bob goes on", sees("bob"))
	var code int
	if p.JS(&code, "call('ann', 'GET', '/api/whoami')"); code != http.StatusUnauthorized {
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
		p.JS(nil, "watch(%q, 'p')", name)
	}
	r.until(30*time.Second, "both pictures are connecting", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.waited > 1 && lookOf(p, "ann").Answered && lookOf(p, "bob").Answered
	})
	r.admin(n, http.MethodDelete, "/sessions/bob", nil)
	r.until(10*time.Second, "bob's signals are closed", func() bool { return lookOf(p, "bob").Signals == 3 })
	close(held)
	r.until(30*time.Second, "ann sees", func() bool { return lookOf(p, "ann").Frames > 0 })
	// Picture and sound have to be running, or closing the connection below would show nothing. When this fails with a
	// newer Neko, it may close such a connection itself by now.
	var l look
	r.until(30*time.Second, "Neko alone shows bob the picture although he was ended", func() bool {
		before := l
		l = lookOf(p, "bob")
		return before.Frames > 0 && l.Frames > before.Frames && before.Sound > 0 && l.Sound > before.Sound
	})
	t.Logf("ended while connecting, bob then has: %+v", l)
	closed := n.end(l.Name)
	time.Sleep(time.Second)
	before, ann := lookOf(p, "bob"), lookOf(p, "ann")
	time.Sleep(5 * time.Second)
	if now := lookOf(p, "bob"); closed == 0 || now.Frames != before.Frames || now.Sound != before.Sound {
		t.Errorf("%d connections closed, and bob still sees or hears: %+v, then %+v", closed, before, now)
	}
	if now := lookOf(p, "ann"); now.Frames == ann.Frames {
		t.Errorf("ann's picture stopped too: %+v", now)
	}
	if got := r.types(p, map[string]string{"bob": "b"}); got != "" {
		t.Errorf("an ended viewer typed %q", got)
	}
}
