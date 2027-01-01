package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw"
)

// fakeMachine is a Docker that keeps what it was asked to make, and the machine around it.
type fakeMachine struct {
	mu         sync.Mutex
	calls      [][]string
	stdin      map[int]string // what each call got on standard input, by its index
	version    string
	endpoint   string
	arch       string
	total      int64
	free       int64
	volumes    map[string]string    // name: the worker it belongs to
	containers map[string][2]string // name: the worker it belongs to, and its setup label
	enrolled   bool                 // the state volume has gateway.json
	enrolOut   string
	enrolFails bool
	logs       string
}

// exitErr is a command that ran and failed.
type exitErr int

func (e exitErr) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func newMachine() *fakeMachine {
	return &fakeMachine{version: "28.3.1", endpoint: "unix:///var/run/docker.sock", arch: "x86_64", total: 32 << 30, free: 16 << 30,
		volumes: map[string]string{}, containers: map[string][2]string{}, stdin: map[int]string{},
		enrolOut: "worker key brk_den\nenrolled as brh_den in wsp_test\n",
		logs:     `{"time":"2026-12-31T00:00:00Z","level":"INFO","msg":"kelso-browserd runs","name":"den","sandbox":true}` + "\n"}
}

func (m *fakeMachine) socketGroup() (uint32, error) { return 998, nil }
func (m *fakeMachine) freeMemory() (int64, bool)    { return m.free, true }
func (m *fakeMachine) hostname() (string, error)    { return "Den.example", nil }

// value is the word after flag in args.
func value(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

// labelled is the value of a --label of args.
func labelled(args []string, key string) string {
	for i, a := range args {
		if a == "--label" && i+1 < len(args) {
			if v, ok := strings.CutPrefix(args[i+1], key+"="); ok {
				return v
			}
		}
	}
	return ""
}

func (m *fakeMachine) docker(_ context.Context, stdin io.Reader, args ...string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, args)
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		m.stdin[len(m.calls)-1] = string(b)
	}
	filter := strings.TrimPrefix(value(args, "--filter"), "label=")
	switch args[0] {
	case "version":
		return m.version + "\n", nil
	case "context":
		return m.endpoint + "\n", nil
	case "info":
		return m.arch + " " + strconv.FormatInt(m.total, 10) + "\n", nil
	case "build", "logs", "inspect":
		if args[0] == "logs" {
			return m.logs, nil
		}
		if args[0] == "inspect" {
			return "true\n", nil
		}
		return "sha256:1\n", nil
	case "ps":
		var out strings.Builder
		for _, name := range slices.Sorted(func(yield func(string) bool) {
			for n := range m.containers {
				if !yield(n) {
					return
				}
			}
		}) {
			c := m.containers[name]
			switch {
			case filter == browserSetupLabel && c[1] != "":
				out.WriteString(c[0] + "\n")
			case filter == browserHostLabel+"="+c[0]:
				out.WriteString(name + "\t" + c[1] + "\n")
			}
		}
		return out.String(), nil
	case "stop":
		return "", nil
	case "rm":
		delete(m.containers, args[len(args)-1])
		return "", nil
	case "container":
		switch args[1] {
		case "inspect":
			c, ok := m.containers[args[len(args)-1]]
			if !ok {
				return "", exitErr(1)
			}
			return c[1] + "\n", nil
		case "ls":
			return "", nil
		}
	case "network":
		return "", nil
	case "volume":
		name := args[len(args)-1]
		switch args[1] {
		case "inspect":
			if _, ok := m.volumes[name]; !ok {
				return "", exitErr(1)
			}
			return "", nil
		case "create":
			m.volumes[name] = labelled(args, browserHostLabel)
			return name + "\n", nil
		case "rm":
			delete(m.volumes, name)
			return "", nil
		case "ls":
			var out strings.Builder
			for v, w := range m.volumes {
				if filter == browserHostLabel+"="+w {
					out.WriteString(v + "\n")
				}
			}
			return out.String(), nil
		}
	case "run":
		switch {
		case slices.Contains(args, "-key"):
			return "brk_den\n", nil
		case value(args, "--entrypoint") == "test":
			if m.enrolled {
				return "", nil
			}
			return "", exitErr(1)
		case slices.Contains(args, "-enrol"):
			if m.enrolFails {
				return "worker key brk_den\n", &dockerError{args: args, err: exitErr(1), said: "the gateway refused this worker's join token"}
			}
			m.enrolled = true
			return m.enrolOut, nil
		case slices.Contains(args, "-d"):
			m.containers[value(args, "--name")] = [2]string{labelled(args, browserHostLabel), labelled(args, browserSetupLabel)}
			return "c0ffee\n", nil
		}
	}
	return "", exitErr(125)
}

// changes are the calls that change something: everything but looking.
func (m *fakeMachine) changes() [][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out [][]string
	for _, c := range m.calls {
		switch {
		case slices.Contains([]string{"version", "context", "info", "ps", "logs", "inspect"}, c[0]):
		case len(c) > 1 && slices.Contains([]string{"inspect", "ls"}, c[1]):
		case c[0] == "run" && value(c, "--entrypoint") == "test":
		default:
			out = append(out, c)
		}
	}
	return out
}

// call is the first call whose arguments begin with prefix, and its index.
func (m *fakeMachine) call(t *testing.T, match func([]string) bool) ([]string, int) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, c := range m.calls {
		if match(c) {
			return c, i
		}
	}
	return nil, -1
}

// checkout makes a folder that looks like a checkout of kelso.
func checkout(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "browser", "image"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.work", filepath.Join("browser", "image", "Dockerfile")} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func setupHarness(t *testing.T) (*harness, *fakeMachine, string) {
	h := newHarness(t)
	h.loginAdmin()
	m := newMachine()
	h.machine = m
	return h, m, checkout(t)
}

// Setup says what it makes, how much memory that takes and that the worker gets Docker's socket, before it changes
// anything; whoever says no has changed nothing.
func TestBrowserSetupSaysFirstWhatItMakes(t *testing.T) {
	h, m, src := setupHarness(t)
	r := h.runTTYIn("\n\nn\n", "browser", "setup", "--source", src)
	if r.code == 0 || !strings.Contains(r.err, "cancelled") {
		t.Fatalf("no: %d %s", r.code, r.err)
	}
	for _, want := range []string{"kelso-browserd-den", "kelso-browserd-den-state", "root on a Linux machine", "your personal worker den",
		"on the machine Den.example", "Up to 2 browsers at once, 2.0 GiB each, take 7.2 GiB", "16.0 GiB is free", "opens no port"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("the plan doesn't say %q:\n%s", want, r.err)
		}
	}
	if c := m.changes(); len(c) != 0 {
		t.Errorf("changed before the answer: %v", c)
	}
	if len(h.g.BrowserHostTokens) != 0 {
		t.Error("a join token was made")
	}
	if r := h.run("browser", "setup", "--source", src); r.code != 2 || !strings.Contains(r.err, "add --yes") || len(m.changes()) != 0 {
		t.Errorf("without a terminal and --yes: %d %s", r.code, r.err)
	}
}

// One command and one touch: setup builds the images from the checkout, makes the key in the worker's volume, makes a
// local join token for that key and this machine, hands it to the worker on its standard input only, and starts the
// worker with a restart policy and its limits.
func TestBrowserSetupEnrolsTheWorker(t *testing.T) {
	h, m, src := setupHarness(t)
	steps := len(h.g.StepUpRequests)
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code != 0 {
		t.Fatalf("setup: %d %s", r.code, r.err)
	}
	if got := r.json(t); got["browser_host_id"] != "brh_den" || got["enrolled_now"] != true || got["sandbox"] != true || got["name"] != "den" {
		t.Errorf("result %v", got)
	}
	if n := len(h.g.StepUpRequests) - steps; n != 1 {
		t.Errorf("%d step-ups", n)
	}
	if len(h.g.BrowserHostTokens) != 1 {
		t.Fatalf("%d tokens", len(h.g.BrowserHostTokens))
	}
	tok := h.g.BrowserHostTokens[0]
	if tok.Name != "den" || tok.Scope != "personal" || tok.Machine == nil || *tok.Machine != "Den.example" || tok.Key == nil || *tok.Key != "brk_den" {
		t.Errorf("the token's request %+v", tok)
	}
	for _, target := range []string{"browser", "worker"} {
		b, _ := m.call(t, func(c []string) bool { return c[0] == "build" && value(c, "--target") == target })
		if b == nil || value(b, "-f") != filepath.Join(src, "browser", "image", "Dockerfile") || b[len(b)-1] != src {
			t.Errorf("the build of %s: %v", target, b)
		}
	}
	if m.volumes["kelso-browserd-den-state"] != "den" || m.volumes["kelso-browserd-den-sockets"] != "den" {
		t.Errorf("volumes %v", m.volumes)
	}
	enrol, i := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-enrol") })
	if enrol == nil || m.stdin[i] != fakegw.BrowserHostJoin+"\n" || value(enrol, "--network") != "host" ||
		value(enrol, "-gateway") != h.g.URL() || value(enrol, "--memory") == "" {
		t.Errorf("the enrolment: %v, stdin %q", enrol, m.stdin[i])
	}
	for _, c := range m.calls {
		if slices.ContainsFunc(c, func(a string) bool { return strings.Contains(a, fakegw.BrowserHostJoin) }) {
			t.Errorf("the token is in the arguments of docker %v", c[0])
		}
	}
	start, _ := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-d") })
	for flag, want := range map[string]string{"--name": "kelso-browserd-den", "--restart": "unless-stopped", "--network": "host",
		"--group-add": "998", "--memory": "268435456", "--memory-swap": "268435456", "--pids-limit": "256", "--cap-drop": "ALL",
		"-memory": "2147483648", "-slots": "2", "-name": "den", "-socket-volume": "kelso-browserd-den-sockets"} {
		if got := value(start, flag); got != want {
			t.Errorf("the worker's %s is %q, not %q", flag, got, want)
		}
	}
	if slices.Contains(start, "--privileged") || slices.Contains(start, "-p") || slices.Contains(start, "--publish") {
		t.Errorf("the worker: %v", start)
	}
	if labelled(start, browserSetupLabel) != "kelso-browserd-den-state" {
		t.Errorf("the worker's labels: %v", start)
	}
	if !strings.Contains(r.err, "Chromium's own sandbox works") || !strings.Contains(r.err, "Next: a profile") {
		t.Errorf("stderr:\n%s", r.err)
	}
}

// The limits are defaults that flags change, and the memory they need is checked against what the machine has free.
func TestBrowserSetupLimitsAreFlags(t *testing.T) {
	h, m, src := setupHarness(t)
	if r := h.run("browser", "setup", "--source", src, "--yes", "--name", "lab", "--shared", "--browsers", "3", "--memory", "3g",
		"--worker-memory", "512m"); r.code != 0 {
		t.Fatalf("setup: %d %s", r.code, r.err)
	}
	start, _ := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-d") })
	for flag, want := range map[string]string{"--name": "kelso-browserd-lab", "--memory": "536870912", "-memory": "3221225472", "-slots": "3"} {
		if got := value(start, flag); got != want {
			t.Errorf("%s is %q, not %q", flag, got, want)
		}
	}
	if tok := h.g.BrowserHostTokens[0]; tok.Scope != "shared" || tok.Name != "lab" {
		t.Errorf("the token's request %+v", tok)
	}
}

// Running setup again repairs and updates what is there: the images are built again and the worker starts anew with the
// key and the memory it has, without a new token, and no volume is touched.
func TestBrowserSetupAgainKeepsTheWorker(t *testing.T) {
	h, m, src := setupHarness(t)
	m.volumes["kelso-browserd-den-state"], m.volumes["kelso-browserd-den-sockets"] = "den", "den"
	m.volumes["kelso-browser-den-profile-prf_a"] = "den"
	m.containers["kelso-browserd-den"] = [2]string{"den", "kelso-browserd-den-state"}
	m.enrolled = true
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code != 0 {
		t.Fatalf("setup again: %d %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "is here already") || !strings.Contains(r.err, "its profiles stay") {
		t.Errorf("stderr:\n%s", r.err)
	}
	if len(h.g.BrowserHostTokens) != 0 {
		t.Error("a new token for a worker that is enrolled")
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-enrol") }); c != nil {
		t.Error("enrolled again")
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "volume" && (c[1] == "rm" || c[1] == "create") }); c != nil {
		t.Errorf("a volume changed: %v", c)
	}
	stop, i := m.call(t, func(c []string) bool { return c[0] == "stop" })
	_, key := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-key") })
	_, start := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-d") })
	if stop == nil || value(stop, "--time") != "60" || i > key || key > start {
		t.Errorf("the old worker ends before the new one starts: stop %d, key %d, start %d", i, key, start)
	}
	if _, ok := m.volumes["kelso-browser-den-profile-prf_a"]; !ok {
		t.Error("the profile is gone")
	}
}

// What setup refuses, it refuses before it changes anything or makes a token.
func TestBrowserSetupRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(m *fakeMachine)
		args   []string
		want   string
	}{
		{"an old Docker", func(m *fakeMachine) { m.version = "27.5.1" }, nil, "older than 28"},
		{"another socket", func(m *fakeMachine) { m.endpoint = "unix:///run/user/1000/docker.sock" }, nil, "Docker's default socket"},
		{"another architecture", func(m *fakeMachine) { m.arch = "riscv64" }, nil, "amd64 or arm64"},
		{"too little memory", func(m *fakeMachine) { m.free = 6 << 30 }, nil, "choose fewer with --browsers"},
		{"a name that another worker has", func(m *fakeMachine) {
			m.containers["kelso-browserd-den"] = [2]string{"den", "somebody-elses-state"}
		}, nil, "another worker on this Docker has the name den"},
		{"a container of the name that setup didn't make", func(m *fakeMachine) {
			m.containers["kelso-browserd-den"] = [2]string{"", ""}
		}, nil, "setup didn't make"},
		{"a bad name", nil, []string{"--name", "Den!"}, "lower-case letters"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, m, src := setupHarness(t)
			if c.change != nil {
				c.change(m)
			}
			r := h.run(append([]string{"browser", "setup", "--source", src, "--yes"}, c.args...)...)
			if r.code == 0 || !strings.Contains(r.err, c.want) {
				t.Errorf("%d %s", r.code, r.err)
			}
			if ch := m.changes(); len(ch) != 0 {
				t.Errorf("changed: %v", ch)
			}
			if len(h.g.BrowserHostTokens) != 0 {
				t.Error("a token was made")
			}
		})
	}
	t.Run("no checkout", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		t.Chdir(t.TempDir())
		r := h.run("browser", "setup", "--yes")
		if r.code == 0 || !strings.Contains(r.err, "no image of kelso's browser worker is published yet") || !strings.Contains(r.err, "--source") {
			t.Errorf("%d %s", r.code, r.err)
		}
		if len(m.changes()) != 0 {
			t.Error("changed")
		}
	})
}

// A worker that doesn't enrol isn't started, and setup says what becomes of the token.
func TestBrowserSetupAWorkerThatDoesntEnrol(t *testing.T) {
	h, m, src := setupHarness(t)
	m.enrolFails = true
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "refused this worker's join token") || !strings.Contains(r.err, "expires by itself within ten minutes") {
		t.Errorf("%d %s", r.code, r.err)
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "run" && slices.Contains(c, "-d") }); c != nil {
		t.Error("the worker was started")
	}
}

// Removing the worker asks before it deletes profiles: a no, or --yes alone, keeps them with the worker's key, so that
// setup brings them back.
func TestBrowserRemoveAsksBeforeItDeletesProfiles(t *testing.T) {
	worker := func(m *fakeMachine) {
		for _, v := range []string{"kelso-browserd-den-state", "kelso-browserd-den-sockets", "kelso-browser-den-profile-prf_a",
			"kelso-browser-den-profile-prf_b"} {
			m.volumes[v] = "den"
		}
		m.volumes["kelso-browser-other-profile-prf_c"] = "other"
		m.containers["kelso-browserd-den"] = [2]string{"den", "kelso-browserd-den-state"}
	}
	kept := func(t *testing.T, m *fakeMachine, r result) {
		t.Helper()
		if r.code != 0 || r.json(t)["profiles_deleted"] != false {
			t.Fatalf("%d %s %s", r.code, r.out, r.err)
		}
		if _, ok := m.containers["kelso-browserd-den"]; ok {
			t.Error("the container stays")
		}
		for _, v := range []string{"kelso-browserd-den-state", "kelso-browser-den-profile-prf_a", "kelso-browser-den-profile-prf_b"} {
			if _, ok := m.volumes[v]; !ok {
				t.Errorf("%s is gone", v)
			}
		}
		if !strings.Contains(r.err, "prf_a, prf_b") {
			t.Errorf("the profiles aren't named:\n%s", r.err)
		}
	}
	t.Run("no", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		worker(m)
		kept(t, m, h.runTTYIn("y\nn\n", "browser", "remove"))
	})
	t.Run("--yes alone", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		worker(m)
		kept(t, m, h.run("browser", "remove", "--yes"))
	})
	t.Run("yes", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		worker(m)
		r := h.runTTYIn("y\ny\n", "browser", "remove")
		if r.code != 0 || r.json(t)["profiles_deleted"] != true {
			t.Fatalf("%d %s", r.code, r.err)
		}
		if len(m.volumes) != 1 || m.volumes["kelso-browser-other-profile-prf_c"] != "other" {
			t.Errorf("volumes left: %v", m.volumes)
		}
	})
	t.Run("without a terminal", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		worker(m)
		if r := h.run("browser", "remove"); r.code != 2 || len(m.changes()) != 0 {
			t.Errorf("%d %s, changes %v", r.code, r.err, m.changes())
		}
	})
}
