package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// fakeMachine is a Docker that keeps what it was asked to make, and the machine around it.
type fakeMachine struct {
	mu          sync.Mutex
	calls       [][]string
	stdin       map[int]string // what each call got on standard input, by its index
	version     string
	endpoint    string
	arch        string
	total       int64
	free        int64
	noBuildx    bool
	images      bool              // the worker's image is there
	volumes     map[string]string // name: the worker it belongs to
	contexts    map[string]map[string]string
	accepted    int64
	connects    bool
	inUse       map[string]bool      // volumes that a container uses
	containers  map[string][2]string // name: the worker it belongs to, and its setup label
	args        map[string][]string  // a container's arguments after its image
	memory      map[string]int64     // a container's memory
	exitCode    string
	state       string // of the worker's container: running, restarting, restarts
	readFailure string
	gateway     string // the state volume's gateway.json, "" for none
	enrolHost   string
	enrolOut    string
	enrolSays   []string // what the worker says while it enrols, before the rest
	enrolFails  bool
	said        string // the worker's log
}

// exitErr is a command that ran and failed.
type exitErr int

func (e exitErr) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func newMachine() *fakeMachine {
	return &fakeMachine{version: "28.3.1", endpoint: "unix:///var/run/docker.sock", arch: "x86_64", total: 32 << 30, free: 16 << 30, connects: true,
		contexts: map[string]map[string]string{},
		volumes:  map[string]string{}, inUse: map[string]bool{}, containers: map[string][2]string{}, args: map[string][]string{},
		memory: map[string]int64{}, stdin: map[int]string{}, state: "true false 0", exitCode: "0", images: true,
		enrolHost: "brh_den",
		enrolOut:  "worker key brk_den\nenrolled as brh_den in wsp_test\n",
		said:      `{"time":"2026-12-31T00:00:00Z","level":"INFO","msg":"kelso-browserd runs","name":"den","sandbox":true}` + "\n"}
}

func (m *fakeMachine) socketGroup() (uint32, error) { return 998, nil }
func (m *fakeMachine) freeMemory() (int64, bool)    { return m.free, true }
func (m *fakeMachine) hostname() (string, error)    { return "Den.example", nil }

func (m *fakeMachine) logs(_ context.Context, container string) (string, error) {
	m.record([]string{"logs", container}, nil)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.said, nil
}

func (m *fakeMachine) stream(ctx context.Context, stdin io.Reader, said func(string), args ...string) (string, error) {
	m.mu.Lock()
	says := slices.Clone(m.enrolSays)
	m.mu.Unlock()
	for _, l := range says {
		said(l)
		if ctx.Err() != nil {
			m.record(args, stdin)
			return "", &dockerError{args: args, err: ctx.Err()}
		}
	}
	out, err := m.docker(ctx, stdin, args...)
	for l := range strings.Lines(out) {
		said(strings.TrimSpace(l))
	}
	return out, err
}

func (m *fakeMachine) record(args []string, stdin io.Reader) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, args)
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		m.stdin[len(m.calls)-1] = string(b)
	}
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

// after are the arguments after the image.
func after(args []string, image string) []string {
	if i := slices.Index(args, image); i >= 0 {
		return args[i+1:]
	}
	return nil
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (m *fakeMachine) docker(_ context.Context, stdin io.Reader, args ...string) (string, error) {
	m.record(args, stdin)
	m.mu.Lock()
	defer m.mu.Unlock()
	filter := strings.TrimPrefix(value(args, "--filter"), "label=")
	last := args[len(args)-1]
	switch args[0] {
	case "version":
		return m.version + "\n", nil
	case "context":
		return m.endpoint + "\n", nil
	case "info":
		return m.arch + " " + strconv.FormatInt(m.total, 10) + "\n", nil
	case "buildx":
		if m.noBuildx {
			return "", exitErr(1)
		}
		if args[1] == "build" {
			m.images = true
		}
		return "sha256:1\n", nil
	case "image":
		if !m.images {
			return "", exitErr(1)
		}
		return "sha256:1\n", nil
	case "ps":
		var out strings.Builder
		for _, name := range sorted(m.containers) {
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
		delete(m.containers, last)
		return "", nil
	case "container":
		switch args[1] {
		case "inspect":
			c, ok := m.containers[last]
			if !ok {
				return "", &dockerError{args: args, err: exitErr(1), said: "no such container"}
			}
			f := value(args, "--format")
			switch {
			case strings.Contains(f, browserSetupLabel):
				return c[1] + "\n", nil
			case strings.Contains(f, browserHostLabel):
				return c[0] + "\n", nil
			case strings.Contains(f, ".State.ExitCode"):
				return m.exitCode + "\n", nil
			case strings.Contains(f, ".State"):
				return m.state + "\n", nil
			case strings.Contains(f, ".Args"):
				b, _ := json.Marshal(m.args[last])
				return string(b) + " " + strconv.FormatInt(m.memory[last], 10) + "\n", nil
			}
			return "", nil
		case "ls":
			return "", nil
		}
	case "network":
		return "", nil
	case "volume":
		switch args[1] {
		case "inspect":
			owner, ok := m.volumes[last]
			if !ok {
				return "", &dockerError{args: args, err: exitErr(1), said: "no such volume"}
			}
			labels := map[string]string{browserHostLabel: owner}
			for k, v := range m.contexts[last] {
				labels[k] = v
			}
			b, _ := json.Marshal(labels)
			return string(b), nil
		case "create":
			m.volumes[last] = labelled(args, browserHostLabel)
			m.contexts[last] = map[string]string{}
			for _, key := range []string{setupGatewayLabel, setupIdentityLabel, setupWorkspaceLabel, setupUserLabel} {
				m.contexts[last][key] = labelled(args, key)
			}
			return last + "\n", nil
		case "rm":
			if m.inUse[last] {
				return "", &dockerError{args: args, err: exitErr(1), said: "volume is in use"}
			}
			delete(m.volumes, last)
			return "", nil
		case "ls":
			var out strings.Builder
			for _, v := range sorted(m.volumes) {
				w := m.volumes[v]
				switch {
				case filter == browserHostLabel+"="+w:
					out.WriteString(v + "\n")
				case filter == browserHostLabel && w != "":
					out.WriteString(v + "\t" + w + "\n")
				}
			}
			return out.String(), nil
		}
	case "run":
		switch {
		case slices.Contains(args, "-key"):
			return "brk_den\n", nil
		case value(args, "--entrypoint") == "cat":
			if m.readFailure != "" {
				return "", &dockerError{args: args, err: exitErr(1), said: m.readFailure}
			}
			if m.gateway == "" {
				return "", &dockerError{args: args, err: exitErr(1), said: "cat: " + workerStateDir + "/gateway.json: No such file or directory"}
			}
			return m.gateway, nil
		case value(args, "--entrypoint") == "sh":
			return "", nil
		case slices.Contains(args, "-enrol"):
			if m.enrolFails {
				return "worker key brk_den\n", &dockerError{args: args, err: exitErr(1), said: "the gateway refused this worker's join token"}
			}
			m.gateway = `{"host":"` + m.enrolHost + `"}`
			return m.enrolOut, nil
		case slices.Contains(args, "-d"):
			if m.connects {
				m.accepted++
			}
			name := value(args, "--name")
			m.containers[name] = [2]string{labelled(args, browserHostLabel), labelled(args, browserSetupLabel)}
			m.args[name] = after(args, workerImage)
			m.memory[name], _ = strconv.ParseInt(value(args, "--memory"), 10, 64)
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
		case slices.Contains([]string{"version", "context", "info", "ps", "logs", "image"}, c[0]):
		case c[0] == "buildx" && c[1] == "version":
		case len(c) > 1 && slices.Contains([]string{"inspect", "ls"}, c[1]):
		case c[0] == "run" && value(c, "--entrypoint") == "cat":
		default:
			out = append(out, c)
		}
	}
	return out
}

// call is the first call that matches, and its index.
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

func isRun(flag string) func([]string) bool {
	return func(c []string) bool { return c[0] == "run" && slices.Contains(c, flag) }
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
	clock := h.fakeClock()
	h.g.Now = clock.Now
	h.g.Checker.Now = clock.Now
	h.g.BrowserHostSignIns = func(string) int64 { return 0 }
	h.loginAdmin()
	m := newMachine()
	h.machine = m
	h.g.BrowserHostConnection = func(string) int64 { m.mu.Lock(); defer m.mu.Unlock(); return m.accepted }
	return h, m, checkout(t)
}

// enrolledHere makes the worker den here, enrolled with the harness's gateway as brh_den, with a record in kelso.
func enrolledHere(h *harness, m *fakeMachine, status gen.BrowserHostStatus, container bool) {
	m.volumes["kelso-browserd-den-state"], m.volumes["kelso-browserd-den-sockets"] = "den", "den"
	gid := base64.RawURLEncoding.EncodeToString(h.g.BrowserHostGID())
	m.gateway = `{"gateway":"` + h.g.URL() + `","gateway_identity":"` + gid + `","host":"brh_den","workspace":"` + fakegw.Workspace + `"}`
	if container {
		m.containers["kelso-browserd-den"] = [2]string{"den", "kelso-browserd-den-state"}
		m.args["kelso-browserd-den"] = []string{"-name", "den", "-memory", "2147483648", "-slots", "2"}
		m.memory["kelso-browserd-den"] = 256 << 20
	}
	h.g.BrowserHosts = append(h.g.BrowserHosts, gen.BrowserHost{Id: "brh_den", Name: "den", Status: status, Scope: "personal",
		Owner: ptrTo("usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"), Machine: ptrTo("Den.example"), CreatedAt: time.Now()})
}

// testCA is a CA certificate as PEM.
func testCA(t *testing.T) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now(),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Setup says what it makes, one thing a line, how much memory that takes and that the worker gets Docker's socket, before
// it changes anything; whoever says no has changed nothing.
func TestBrowserSetupSaysFirstWhatItMakes(t *testing.T) {
	h, m, src := setupHarness(t)
	r := h.runTTYIn("\n\nn\n", "browser", "setup", "--source", src)
	if r.code == 0 || !strings.Contains(r.err, "cancelled") {
		t.Fatalf("no: %d %s", r.code, r.err)
	}
	lines := strings.Split(r.err, "\n")
	for _, want := range []string{"  - the container kelso-browserd-den, on this machine's own network",
		"  - the volumes kelso-browserd-den-state", "The worker gets Docker's socket: full power over this machine (root on Linux)."} {
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, want) }) {
			t.Errorf("no line begins with %q:\n%s", want, r.err)
		}
	}
	for _, want := range []string{"your personal worker den", "on the machine Den.example",
		"Up to 2 browsers at once, 2.0 GiB each, and 256 MiB for the worker take 7.2 GiB", "16.0 GiB is free", "opens no port"} {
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

// One command: setup builds the images from the checkout with BuildKit into this Docker, makes the key in the worker's
// volume, makes a local join token for that key and this machine, hands it to the worker on its standard input only, and
// starts the worker with a restart policy and its limits. No run asks a registry for an image.
func TestBrowserSetupEnrolsTheWorker(t *testing.T) {
	h, m, src := setupHarness(t)
	m.images = false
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
		b, _ := m.call(t, func(c []string) bool { return c[0] == "buildx" && value(c, "--target") == target })
		if b == nil || b[1] != "build" || value(b, "--builder") != "default" || !slices.Contains(b, "--load") ||
			value(b, "-f") != filepath.Join(src, "browser", "image", "Dockerfile") || value(b, "--build-arg") != "" || b[len(b)-1] != src {
			t.Errorf("the build of %s: %v", target, b)
		}
	}
	if m.volumes["kelso-browserd-den-state"] != "den" || m.volumes["kelso-browserd-den-sockets"] != "den" {
		t.Errorf("volumes %v", m.volumes)
	}
	enrol, i := m.call(t, isRun("-enrol"))
	if enrol == nil || m.stdin[i] != fakegw.BrowserHostJoin+"\n" || value(enrol, "--network") != "host" ||
		value(enrol, "-gateway") != h.g.URL() || value(enrol, "--memory") == "" {
		t.Errorf("the enrolment: %v, stdin %q", enrol, m.stdin[i])
	}
	for _, c := range m.calls {
		if slices.ContainsFunc(c, func(a string) bool { return strings.Contains(a, fakegw.BrowserHostJoin) }) {
			t.Errorf("the token is in the arguments of docker %v", c[0])
		}
		if c[0] == "run" && value(c, "--pull") != "never" {
			t.Errorf("a run that may pull: %v", c)
		}
	}
	start, _ := m.call(t, isRun("-d"))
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
	if !strings.Contains(r.err, "Chromium's own sandbox works") || !strings.Contains(r.err, "Next: connect a website account") ||
		!strings.Contains(r.err, "  enrolled as brh_den") {
		t.Errorf("stderr:\n%s", r.err)
	}
}

// The confirmation comes after the build. When nobody gave it in time, setup asks on a terminal whether to ask again, with
// a new confirmation for the same request; a no, a denial and a run without questions end it.
func TestBrowserSetupAsksAgainWhenTheConfirmationRanOut(t *testing.T) {
	for name, c := range map[string]struct {
		answers string
		denied  bool
		yes     bool
		stepUps int
		done    bool
	}{
		"asked again":       {answers: "\n\ny\n\ny\n", stepUps: 3, done: true},
		"declined":          {answers: "\n\ny\nn\n", stepUps: 1},
		"denied":            {answers: "\n\ny\n\n", denied: true, stepUps: 1},
		"without questions": {yes: true, stepUps: 1},
	} {
		t.Run(name, func(t *testing.T) {
			h, m, src := setupHarness(t)
			m.images = false
			h.tty, h.envs = true, map[string]string{"KELSO_PROMPTS": "plain"}
			if h.g.StepUpsExpire = 2; c.denied {
				h.g.StepUpsExpire, h.g.StepUpOutcome = 0, "denied"
			}
			before := h.g.StepUps()
			args := []string{"browser", "setup", "--source", src}
			if c.yes {
				args = append(args, "--yes")
			}
			r := h.runTTYIn(c.answers, args...)
			if n := h.g.StepUps() - before; n != c.stepUps {
				t.Errorf("%d confirmations, not %d", n, c.stepUps)
			}
			if (r.code == 0) != c.done || (len(h.g.BrowserHostTokens) == 1) != c.done {
				t.Errorf("code %d, %d tokens\n%s", r.code, len(h.g.BrowserHostTokens), r.err)
			}
		})
	}
}

// Without the top-level sign-in, setup signs in on a terminal before the plan and any build, and names the command
// without one, before it changes anything.
func TestBrowserSetupSignsInAtTheTopFirst(t *testing.T) {
	h := newHarness(t)
	h.login()
	m := newMachine()
	h.g.BrowserHostConnection = func(string) int64 { m.mu.Lock(); defer m.mu.Unlock(); return m.accepted }
	h.machine, m.images = m, false
	src := checkout(t)
	if r := h.run("browser", "setup", "--source", src, "--yes"); r.code == 0 || !strings.Contains(r.err, "kelso login --admin") ||
		len(m.changes()) != 0 {
		t.Fatalf("without a terminal: %d %s, changes %v", r.code, r.err, m.changes())
	}
	h.browse, h.tty, h.envs = follow(t, h), true, map[string]string{"KELSO_PROMPTS": "plain"} // a terminal that opens the browser
	r := h.runTTYIn("\n\ny\n", "browser", "setup", "--source", src)
	if r.code != 0 {
		t.Fatalf("on a terminal: %d %s", r.code, r.err)
	}
	signed, plan := strings.Index(r.err, "Signed in at the top level"), strings.Index(r.err, "kelso browser setup makes")
	if signed < 0 || plan < signed || len(h.g.BrowserHostTokens) != 1 {
		t.Errorf("the sign-in comes at %d, the plan at %d:\n%s", signed, plan, r.err)
	}
}

// The limits are defaults that flags change, and the memory they need is checked against what the machine has free.
func TestBrowserSetupLimitsAreFlags(t *testing.T) {
	h, m, src := setupHarness(t)
	if r := h.run("browser", "setup", "--source", src, "--yes", "--name", "lab", "--shared", "--browsers", "3", "--memory", "3g",
		"--worker-memory", "512m"); r.code != 0 {
		t.Fatalf("setup: %d %s", r.code, r.err)
	}
	start, _ := m.call(t, isRun("-d"))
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
// key, the memory and the limits it has, without a new token, and no volume is touched. That its browsers end is said
// before the question, and what the worker takes now counts as free.
func TestBrowserSetupAgainKeepsTheWorker(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	h.g.BrowserHosts[0].Scope = "shared"
	m.args["kelso-browserd-den"] = []string{"-name", "den", "-memory", "3221225472", "-slots", "4"}
	m.memory["kelso-browserd-den"] = 512 << 20
	m.volumes["kelso-browser-den-profile-prf_a"] = "den"
	m.free = 7 << 30 // its browsers take the rest
	r := h.runTTYIn("\ny\n", "browser", "setup", "--source", src)
	if r.code != 0 {
		t.Fatalf("setup again: %d %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "is here already, active in kelso as brh_den") || !strings.Contains(r.err, "its profiles stay") ||
		strings.Index(r.err, "Its open browsers end") > strings.Index(r.err, "Go on") {
		t.Errorf("stderr:\n%s", r.err)
	}
	if got := r.json(t); got["shared"] != true || got["browser_host_id"] != "brh_den" || got["enrolled_now"] != false {
		t.Errorf("result %v", got)
	}
	if len(h.g.BrowserHostTokens) != 0 {
		t.Error("a new token for a worker that is enrolled")
	}
	if c, _ := m.call(t, isRun("-enrol")); c != nil {
		t.Error("enrolled again")
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "volume" && (c[1] == "rm" || c[1] == "create") }); c != nil {
		t.Errorf("a volume changed: %v", c)
	}
	stop, i := m.call(t, func(c []string) bool { return c[0] == "stop" })
	_, key := m.call(t, isRun("-key"))
	start, at := m.call(t, isRun("-d"))
	if stop == nil || value(stop, "--time") != "60" || i > key || key > at {
		t.Errorf("the old worker ends before the new one starts: stop %d, key %d, start %d", i, key, at)
	}
	if value(start, "-slots") != "4" || value(start, "-memory") != "3221225472" || value(start, "--memory") != "536870912" {
		t.Errorf("the limits it had: %v", start)
	}
	if _, ok := m.volumes["kelso-browser-den-profile-prf_a"]; !ok {
		t.Error("the profile is gone")
	}
}

// A worker here that isn't this person's in kelso, or is another gateway's, is never touched, and setup says whose it
// is; so is a name that a worker of another machine has in kelso.
func TestBrowserSetupLeavesOthersWorkersAlone(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(h *harness, m *fakeMachine)
		want   string
	}{
		{"another workspace", func(h *harness, m *fakeMachine) {
			m.gateway = strings.Replace(m.gateway, fakegw.Workspace, "wsp_other", 1)
		}, "enrolled with another workspace"},
		{"another gateway", func(h *harness, m *fakeMachine) {
			m.gateway = strings.Replace(m.gateway, base64.RawURLEncoding.EncodeToString(h.g.BrowserHostGID()), "b3RoZXI", 1)
			m.containers["kelso-browserd-den-enrol"] = [2]string{"den", ""}
		}, "enrolled with another gateway"},
		{"another person's", func(h *harness, m *fakeMachine) { h.g.BrowserHosts = nil }, "isn't yours"},
		{"another person's listed to an admin", func(h *harness, m *fakeMachine) {
			h.g.BrowserHosts[0].Owner = ptrTo("usr_other")
			m.containers["kelso-browserd-den-enrol"] = [2]string{"den", ""}
		}, "personal to usr_other"},
		{"another person's name without local state", func(h *harness, m *fakeMachine) {
			h.g.BrowserHosts[0].Owner = ptrTo("usr_other")
			delete(m.volumes, "kelso-browserd-den-state")
			delete(m.containers, "kelso-browserd-den")
			m.gateway = ""
		}, "personal to usr_other"},
		{"a personal worker without an owner", func(h *harness, m *fakeMachine) {
			h.g.BrowserHosts[0].Owner = nil
		}, "personal to an unknown owner"},
		{"another machine's name", func(h *harness, m *fakeMachine) {
			delete(m.volumes, "kelso-browserd-den-state")
			delete(m.containers, "kelso-browserd-den")
			m.gateway = ""
			h.g.BrowserHosts[0].Machine = ptrTo("office")
		}, "is on the machine office"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, m, src := setupHarness(t)
			enrolledHere(h, m, gen.BrowserHostStatusActive, true)
			c.change(h, m)
			r := h.run("browser", "setup", "--source", src, "--yes")
			if r.code == 0 || !strings.Contains(r.err, c.want) || !strings.Contains(r.err, "--name") {
				t.Errorf("%d %s", r.code, r.err)
			}
			if ch := m.changes(); len(ch) != 0 {
				t.Errorf("changed: %v", ch)
			}
		})
	}
}

// A worker that was withdrawn is said not to come back and enrolled anew, with a new key, after a yes; one that was said
// not to come back already is enrolled anew at once.
func TestBrowserSetupEnrolsAWorkerAnew(t *testing.T) {
	for _, c := range []struct {
		status gen.BrowserHostStatus
		want   string
		giveUp bool
	}{
		{gen.BrowserHostStatusRemoved, "was withdrawn in kelso", true},
		{gen.BrowserHostStatusGone, "was said in kelso not to come back", false},
	} {
		t.Run(string(c.status), func(t *testing.T) {
			h, m, src := setupHarness(t)
			enrolledHere(h, m, c.status, true)
			m.enrolHost = "brh_new"
			m.enrolOut = strings.ReplaceAll(m.enrolOut, "brh_den", "brh_new")
			r := h.runTTYIn("\ny\n", "browser", "setup", "--source", src)
			if r.code != 0 || !strings.Contains(r.err, c.want) || r.json(t)["enrolled_now"] != true {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if h.g.BrowserHosts[0].Status != gen.BrowserHostStatusGone {
				t.Error("the old record comes back")
			}
			if said := strings.Contains(r.err, "brh_den doesn't come back, as kelso now says"); said != c.giveUp {
				t.Errorf("given up: %v\n%s", said, r.err)
			}
			rm, i := m.call(t, func(c []string) bool { return c[0] == "volume" && c[1] == "rm" && c[2] == "kelso-browserd-den-state" })
			_, key := m.call(t, isRun("-key"))
			if rm == nil || i > key || len(h.g.BrowserHostTokens) != 1 {
				t.Errorf("a new state before the new key: %d, %d; %d tokens", i, key, len(h.g.BrowserHostTokens))
			}
		})
	}
}

// --ca-file puts the CA into the worker's state before it enrols; a file that holds no certificate is refused first.
func TestBrowserSetupCAFile(t *testing.T) {
	h, m, src := setupHarness(t)
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.run("browser", "setup", "--source", src, "--yes", "--ca-file", bad); r.code != 2 || len(m.changes()) != 0 {
		t.Fatalf("a bad file: %d %s", r.code, r.err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, testCA(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.run("browser", "setup", "--source", src, "--yes", "--ca-file", ca); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	put, i := m.call(t, func(c []string) bool { return c[0] == "run" && value(c, "--entrypoint") == "sh" })
	_, enrol := m.call(t, isRun("-enrol"))
	if put == nil || !strings.Contains(m.stdin[i], "BEGIN CERTIFICATE") || !strings.Contains(put[len(put)-1], workerStateDir+"/ca.pem") || i > enrol {
		t.Errorf("the CA: %v at %d, enrolled at %d", put, i, enrol)
	}
}

// A gateway certificate from a CA that the container doesn't know ends the enrolment at once with what to do, rather than
// after ten minutes of trying; the worker's words are shown as they come.
func TestBrowserSetupStopsAtAnUnknownCA(t *testing.T) {
	h, m, src := setupHarness(t)
	m.enrolSays = []string{"worker key brk_den",
		`the gateway doesn't answer yet, trying again: tls: failed to verify certificate: x509: certificate signed by unknown authority`}
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "--ca-file") || !strings.Contains(r.err, "  worker key brk_den") {
		t.Errorf("%d %s", r.code, r.err)
	}
	if c, _ := m.call(t, isRun("-d")); c != nil {
		t.Error("the worker was started")
	}
}

// What an interrupted setup left of its short containers is removed first: an enrolment that goes on holds the state.
func TestBrowserSetupClearsWhatAnInterruptedRunLeft(t *testing.T) {
	h, m, src := setupHarness(t)
	m.containers["kelso-browserd-den-enrol"] = [2]string{"den", ""}
	m.containers["kelso-browserd-den-key"] = [2]string{"someone", ""}
	if r := h.run("browser", "setup", "--source", src, "--yes"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	rm, i := m.call(t, func(c []string) bool { return c[0] == "rm" && c[1] == "--force" })
	_, key := m.call(t, isRun("-key"))
	if rm == nil || rm[2] != "kelso-browserd-den-enrol" || i > key {
		t.Errorf("removed %v at %d, the key at %d", rm, i, key)
	}
	if _, ok := m.containers["kelso-browserd-den-key"]; !ok {
		t.Error("removed a container of another worker's name")
	}
}

// A worker that Docker starts again and again is no worker that runs: setup says so at once, with its last words on lines
// of their own.
func TestBrowserSetupAWorkerThatRestarts(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(strconv.FormatBool(stale), func(t *testing.T) {
			h, m, src := setupHarness(t)
			m.state = "true true 3"
			m.said = `{"time":"2026-12-31T00:00:00Z","level":"ERROR","msg":"kelso-browserd","error":"test-cannot-start"}` + "\n"
			if stale {
				m.said = `{"msg":"kelso-browserd runs","sandbox":true}` + "\n" + m.said
			}
			r := h.run("browser", "setup", "--source", src, "--yes")
			if r.code == 0 || !strings.Contains(r.err, "the worker doesn't start") || !strings.Contains(r.err, "\n  kelso-browserd: test-cannot-start\n") {
				t.Errorf("%d %s", r.code, r.err)
			}
		})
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
		{"no buildx", func(m *fakeMachine) { m.noBuildx = true }, nil, "buildx"},
		{"another architecture", func(m *fakeMachine) { m.arch = "riscv64" }, nil, "amd64 or arm64"},
		{"too little memory", func(m *fakeMachine) { m.free = 6 << 30 }, nil, "choose fewer with --browsers"},
		{"a name that another worker has", func(m *fakeMachine) {
			m.containers["kelso-browserd-den"] = [2]string{"den", "somebody-elses-state"}
		}, nil, "another worker on this Docker has the name den"},
		{"a container of the name that setup didn't make", func(m *fakeMachine) {
			m.containers["kelso-browserd-den"] = [2]string{"", ""}
		}, nil, "setup didn't make"},
		{"browsers of a worker that setup didn't make", func(m *fakeMachine) {
			m.containers["kelso-browser-den-prf_a"] = [2]string{"den", ""}
		}, nil, "browsers of another worker named den"},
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
	t.Run("a Mac", func(t *testing.T) {
		h, m, src := setupHarness(t)
		was := goos
		goos = "darwin"
		t.Cleanup(func() { goos = was })
		r := h.run("browser", "setup", "--source", src, "--yes")
		if r.code == 0 || !strings.Contains(r.err, "the browser worker needs a Linux machine for now; the gateway can stay on this Mac") || len(m.calls) != 0 {
			t.Errorf("%d %s, %d calls", r.code, r.err, len(m.calls))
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
	if c, _ := m.call(t, isRun("-d")); c != nil {
		t.Error("the worker was started")
	}
}

// removable is the worker den with two profiles, beside another worker's profile.
func removable(m *fakeMachine) {
	for _, v := range []string{"kelso-browserd-den-state", "kelso-browserd-den-sockets", "kelso-browser-den-profile-prf_a",
		"kelso-browser-den-profile-prf_b"} {
		m.volumes[v] = "den"
	}
	m.volumes["kelso-browser-other-profile-prf_c"] = "other"
	m.containers["kelso-browserd-den"] = [2]string{"den", "kelso-browserd-den-state"}
}

// Removing the worker asks before it deletes profiles: a no, or --yes alone, keeps them with the worker's key, so that
// setup brings them back. With --delete-profiles it says what it deletes, and no is the default.
func TestBrowserRemoveAsksBeforeItDeletesProfiles(t *testing.T) {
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
		removable(m)
		kept(t, m, h.runTTYIn("y\nn\n", "browser", "remove", "--name", "den"))
	})
	t.Run("--yes alone", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		removable(m)
		kept(t, m, h.run("browser", "remove", "--yes", "--name", "den"))
	})
	t.Run("yes", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		removable(m)
		r := h.runTTYIn("y\ny\n", "browser", "remove", "--name", "den")
		if r.code != 0 || r.json(t)["profiles_deleted"] != true || !strings.Contains(r.err, "its name stays taken there") {
			t.Fatalf("%d %s", r.code, r.err)
		}
		if len(m.volumes) != 1 || m.volumes["kelso-browser-other-profile-prf_c"] != "other" {
			t.Errorf("volumes left: %v", m.volumes)
		}
	})
	t.Run("--delete-profiles, Enter", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		removable(m)
		r := h.runTTYIn("\n", "browser", "remove", "--delete-profiles", "--name", "den")
		if r.code == 0 || !strings.Contains(r.err, "It deletes the data of its 2 profile(s), with their sign-ins: prf_a, prf_b") ||
			strings.Contains(r.err, "stay,") || len(m.changes()) != 0 {
			t.Errorf("%d %s, changes %v", r.code, r.err, m.changes())
		}
	})
	t.Run("without a terminal", func(t *testing.T) {
		h, m, _ := setupHarness(t)
		removable(m)
		if r := h.run("browser", "remove", "--name", "den"); r.code != 2 || len(m.changes()) != 0 {
			t.Errorf("%d %s, changes %v", r.code, r.err, m.changes())
		}
	})
}

// A volume in use stays, the rest goes, and the key goes last: the next remove finds the worker by its volumes, without
// its container, and deletes what is left.
func TestBrowserRemoveDeletesTheKeyLast(t *testing.T) {
	h, m, _ := setupHarness(t)
	removable(m)
	delete(m.volumes, "kelso-browser-other-profile-prf_c")
	m.inUse["kelso-browser-den-profile-prf_a"] = true
	r := h.run("browser", "remove", "--delete-profiles")
	if r.code == 0 || !strings.Contains(r.err, "kelso-browser-den-profile-prf_a") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if _, ok := m.volumes["kelso-browserd-den-state"]; !ok {
		t.Error("the key went while a profile stays")
	}
	if _, ok := m.volumes["kelso-browser-den-profile-prf_b"]; ok {
		t.Error("the other profile stays")
	}
	m.inUse = map[string]bool{}
	if r := h.run("browser", "remove", "--delete-profiles"); r.code != 0 {
		t.Fatalf("again, without a name or a container: %d %s", r.code, r.err)
	}
	if len(m.volumes) != 0 {
		t.Errorf("volumes left: %v", m.volumes)
	}
}

// Remove works on this machine's Docker only, as setup does.
func TestBrowserRemoveOnAnotherDocker(t *testing.T) {
	h, m, _ := setupHarness(t)
	removable(m)
	m.endpoint = "ssh://root@test-elsewhere"
	if r := h.run("browser", "remove", "--delete-profiles"); r.code == 0 || !strings.Contains(r.err, "default socket") || len(m.changes()) != 0 {
		t.Errorf("%d %s, changes %v", r.code, r.err, m.changes())
	}
}

// The real machine reads what docker writes where docker writes it: the worker's log is on standard error, which docker
// logs passes on there, and a stop of setup reaches a docker run as Ctrl-C would, not as a kill.
func TestRealMachineReadsWhatDockerSays(t *testing.T) {
	bin := t.TempDir()
	stopped := filepath.Join(t.TempDir(), "stopped")
	script := `#!/bin/sh
case "$1" in
logs) echo "out-line"; echo '{"msg":"kelso-browserd runs","sandbox":true}' >&2 ;;
version) echo "28.3.1"; echo "a warning" >&2 ;;
run) echo "worker key brk_test"; echo '{"msg":"test-said"}' >&2; echo "enrolled as brh_test in wsp_test" ;;
sleep) trap 'echo term >` + stopped + `; exit 143' TERM; echo ready; while :; do sleep 0.05; done ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: a program to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	m := realMachine{}
	if out, err := m.docker(t.Context(), nil, "version"); err != nil || out != "28.3.1\n" {
		t.Errorf("docker: %q, %v", out, err)
	}
	logs, err := m.logs(t.Context(), "test")
	if _, ok := workerRuns(logs); err != nil || !ok {
		t.Errorf("logs: %q, %v", logs, err)
	}
	var said []string
	out, err := m.stream(t.Context(), nil, func(l string) { said = append(said, l) }, "run")
	if err != nil || enrolledAs.FindStringSubmatch(out) == nil || !slices.Contains(said, `{"msg":"test-said"}`) || len(said) != 3 {
		t.Errorf("stream: %q, %v, said %q", out, err, said)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err = m.stream(ctx, nil, func(l string) {
		if l == "ready" {
			cancel()
		}
	}, "sleep")
	b, _ := os.ReadFile(stopped)
	if err == nil || strings.TrimSpace(string(b)) != "term" {
		t.Errorf("a stopped run: %v, the script heard %q", err, b)
	}
}

// Docker's warnings belong to stderr; its formatted records belong to stdout. Exercise their consumers through the
// real process adapter as well as the fake machine, which can't detect a mix-up between those streams.
func TestBrowserCommandsReadRealMachineRecords(t *testing.T) {
	h, fake, src := setupHarness(t)
	enrolledHere(h, fake, gen.BrowserHostStatusActive, true)
	bin := t.TempDir()
	state := filepath.Join(bin, "gateway.json")
	if err := os.WriteFile(state, []byte(fake.gateway), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
echo 'a Docker warning' >&2
case "$1 $2" in
'version --format') echo 28.3.1 ;;
'context inspect') echo unix:///var/run/docker.sock ;;
'info --format') echo 'x86_64 34359738368' ;;
'buildx version'|'buildx build'|'image inspect') echo sha256:test ;;
'ps -a')
  case "$*" in
  *'label=com.viakelso.browser.setup.read='*) ;;
  *'label=com.viakelso.browser.setup'*) echo den ;;
  *) printf 'kelso-browserd-den\tkelso-browserd-den-state\n' ;;
  esac ;;
'volume inspect') echo '{"com.viakelso.browser.host":"den"}' ;;
'volume ls')
  case "$*" in
  *--quiet*) printf 'kelso-browserd-den-state\nkelso-browser-den-profile-prf_test\n' ;;
  *) printf 'kelso-browserd-den-state\tden\n' ;;
  esac ;;
'container inspect')
  case "$4" in
  *'json .Args'*) echo '["-name","den","-memory","536870912","-slots","1"] 134217728' ;;
  *'State.Running'*) echo 'true false 0' ;;
  *com.viakelso.browser.setup*) echo kelso-browserd-den-state ;;
  *) echo 'Error: no such container' >&2; exit 1 ;;
  esac ;;
'run --rm')
  case "$*" in
  *-look*) cat '` + state + `' ;;
  *-key*) echo brk_den ;;
  *) exit 1 ;;
  esac ;;
'logs kelso-browserd-den')
  if [ -f '` + bin + `/logged' ]; then
    echo '{"msg":"kelso-browserd runs","sandbox":true}' >&2
  else
    touch '` + bin + `/logged'
  fi ;;
'container ls'|'network ls') ;;
'run -d'|'stop --time'|'rm kelso-browserd-den'|'volume rm') ;;
*) echo 'unexpected Docker invocation' >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: a program to run
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	h.machine = realMachine{socket: state}
	h.g.BrowserHostConnection = func(string) int64 {
		if _, err := os.Stat(filepath.Join(bin, "logged")); err == nil {
			return 1
		}
		return 0
	}
	r := h.run("browser", "setup", "--source", src, "--name", "den", "--yes")
	if r.code != 0 {
		t.Fatalf("setup: %d %s", r.code, r.err)
	}
	got := r.json(t)
	if got["browser_host_id"] != "brh_den" || got["browsers"] != float64(1) || got["enrolled_now"] != false || got["sandbox"] != true {
		t.Fatalf("worker's records: %v", got)
	}
	r = h.run("browser", "remove", "--yes", "--delete-profiles")
	if r.code != 0 || !strings.Contains(r.out, "prf_test") {
		t.Fatalf("remove: %d %s %s", r.code, r.out, r.err)
	}
}

// Hosts in the person's own network are theirs to open, by name, and off unless asked for. What that means is said before
// the question. A later setup keeps them, also when it names another, and an empty list takes them back.
func TestBrowserSetupPrivateHosts(t *testing.T) {
	h, m, src := setupHarness(t)
	setup := func(args ...string) (start []string, said string) {
		t.Helper()
		m.calls, m.stdin = nil, map[int]string{}
		r := h.run(append([]string{"browser", "setup", "--source", src, "--yes", "--name", "den"}, args...)...)
		if r.code != 0 {
			t.Fatalf("setup: %d %s", r.code, r.err)
		}
		start, _ = m.call(t, isRun("-d"))
		return start, r.err
	}
	if start, said := setup(); slices.Contains(start, "-private") || strings.Contains(said, "your own network") {
		t.Errorf("open without being asked: %v\n%s", start, said)
	}
	for _, bad := range []string{"http://nas.example", "nas.example:5000", "*.example", "nas.example/admin"} {
		if r := h.run("browser", "setup", "--source", src, "--yes", "--name", "den", "--private-hosts", bad); r.code != 2 || !strings.Contains(r.err, "--private-hosts") {
			t.Errorf("%s: %d %s", bad, r.code, r.err)
		}
	}
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	start, said := setup("--private-hosts", "NAS.example,192.168.1.10")
	if got := value(start, "-private"); got != "nas.example,192.168.1.10" {
		t.Errorf("the worker got %q", got)
	}
	if !strings.Contains(said, "nas.example, 192.168.1.10. Whoever drives such a browser, an agent too, reaches them then.") {
		t.Errorf("the plan doesn't say what it opens:\n%s", said)
	}
	m.args["kelso-browserd-den"] = []string{"-name", "den", "-private", "nas.example,192.168.1.10"}
	if start, said = setup(); value(start, "-private") != "nas.example,192.168.1.10" || !strings.Contains(said, "nas.example") {
		t.Errorf("not kept: %v", start)
	}
	if start, said = setup("--private-hosts", "printer.example,NAS.example"); value(start, "-private") != "nas.example,192.168.1.10,printer.example" ||
		!strings.Contains(said, "nas.example, 192.168.1.10, printer.example.") {
		t.Errorf("another host doesn't come to the earlier ones: %v\n%s", start, said)
	}
	if strings.Contains(said, "every member") {
		t.Errorf("a personal worker is said to be everybody's:\n%s", said)
	}
	if said := strings.Join((&setupOptions{shared: true, private: []string{"nas.example"}}).plan("https://kelso.example", 0, 0), "\n"); !strings.Contains(said, "every member of the workspace can name them") {
		t.Errorf("the plan doesn't say who can use them on a shared worker:\n%s", said)
	}
	m.args["kelso-browserd-den"] = []string{"-name", "den", "-private", "nas.example,192.168.1.10"}
	if start, said = setup("--private-hosts", ""); slices.Contains(start, "-private") || !strings.Contains(said, "reach no host in your own network any more") {
		t.Errorf("not taken back: %v\n%s", start, said)
	}
}
