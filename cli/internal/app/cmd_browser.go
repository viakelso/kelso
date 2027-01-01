package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/sdk/go/api"
)

// `kelso browser setup` and `kelso browser remove`: kelso's own browser worker on this machine's Docker
// (docs/design/38-browser-host.md, Setting up).

func init() {
	register(&command{
		name: "browser setup",
		summary: "Set up kelso's browser worker on this machine's Docker, or repair and update the one that is here " +
			"(passkey step-up); it says what it makes first",
		examples: []string{
			"kelso browser setup",
			"kelso browser setup --name office --shared --browsers 3",
			"kelso browser setup --source ~/src/kelso --memory 3g --yes",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "the worker's name in kelso and on this Docker (default: this machine's)"},
			{Name: "shared", Kind: argv.Bool, Help: "a shared worker, which owners and admins manage (default: your personal one)"},
			{Name: "browsers", Kind: argv.Int, Help: "how many browsers may run at once (default 2)"},
			{Name: "memory", Kind: argv.String, Help: "the memory of one browser, e.g. 2g (default 2g)"},
			{Name: "worker-memory", Kind: argv.String, Help: "the memory of the worker itself, e.g. 256m (default 256m)"},
			{Name: "source", Kind: argv.String, Help: "a checkout of kelso to build the images from (default: the one this runs in)"},
			{Name: "yes", Kind: argv.Bool, Help: "ask nothing: the flags and the defaults answer"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrowserSetup,
	})
	register(&command{
		name:    "browser remove",
		summary: "Remove kelso's browser worker from this machine's Docker; it asks before it deletes any profile",
		examples: []string{
			"kelso browser remove",
			"kelso browser remove --name office --yes",
			"kelso browser remove --name office --delete-profiles",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "the worker's name (default: the one worker that setup made here)"},
			{Name: "delete-profiles", Kind: argv.Bool, Help: "also delete the profiles' data, their sign-ins and the worker's key, without asking"},
			{Name: "yes", Kind: argv.Bool, Help: "ask nothing; profiles stay unless --delete-profiles"},
		}},
		run: runBrowserRemove,
	})
}

const (
	// browserHostLabel is on every container, network and volume of a worker (browser/internal/containers).
	browserHostLabel = "com.viakelso.browser.host"
	// browserSetupLabel is on the worker's own container, with the name of its state volume: a worker that another
	// state volume's containers carry the name of is somebody else's.
	browserSetupLabel = "com.viakelso.browser.setup"
	browserImage      = "kelso-browser"
	workerImage       = "kelso-browserd"
	workerStateDir    = "/var/lib/kelso-browserd" // browser/image/Dockerfile
	workerSocketsDir  = "/run/kelso-browser"
	// Each browser has its transfer folder (512 MiB) and its egress proxy (512 MiB) beside its own memory
	// (browser/internal/containers), and the machine keeps 1 GiB (38 Setting up).
	perBrowserExtra = 1 << 30
	machineReserve  = 1 << 30
	minDocker       = 28
)

var (
	workerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	notInName    = regexp.MustCompile(`[^a-z0-9-]+`)
)

// workerNames are the names of what setup makes for a worker.
type workerNames struct {
	name, container, state, sockets string
}

func namesOf(name string) workerNames {
	c := "kelso-browserd-" + name
	return workerNames{name: name, container: c, state: c + "-state", sockets: c + "-sockets"}
}

// profilePrefix begins the volume of each of a worker's profiles (browser/internal/containers).
func (n workerNames) profilePrefix() string { return "kelso-browser-" + n.name + "-profile-" }

// setupOptions are the answers of a setup.
type setupOptions struct {
	names                     workerNames
	shared                    bool
	browsers                  int
	memory, workerMemory      int64
	source                    string
	machine                   string // the machine's name, which the join token and its step-up name
	again, hasState, enrolled bool
}

// setupResult is what `kelso browser setup` prints.
type setupResult struct {
	Name      string `json:"name"`
	Host      string `json:"browser_host_id,omitempty"`
	Container string `json:"container"`
	State     string `json:"state_volume"`
	Shared    bool   `json:"shared"`
	Browsers  int    `json:"browsers"`
	Enrolled  bool   `json:"enrolled_now"`
	Sandbox   bool   `json:"sandbox"`
}

func runBrowserSetup(ctx context.Context, inv *invocation) error {
	m := inv.machine()
	o := setupOptions{shared: inv.flag("shared"), browsers: 2, memory: 2 << 30, workerMemory: 256 << 20}
	if n, ok := inv.intFlag("browsers"); ok {
		if n < 1 || n > 16 {
			return clierr.Usage("--browsers must be 1 to 16")
		}
		o.browsers = n
	}
	var err error
	if v := inv.str("memory"); v != "" {
		if o.memory, err = parseBytes(v); err != nil || o.memory < 512<<20 {
			return clierr.Usage("--memory must be a size of at least 512m, e.g. 2g")
		}
	}
	if v := inv.str("worker_memory"); v != "" {
		if o.workerMemory, err = parseBytes(v); err != nil || o.workerMemory < 128<<20 {
			return clierr.Usage("--worker-memory must be a size of at least 128m, e.g. 256m")
		}
	}
	if o.machine, err = m.hostname(); err != nil {
		return err
	}
	docker, err := checkDocker(ctx, inv, m)
	if err != nil {
		return err
	}
	if o.source, err = inv.browserSource(); err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	ask := inv.prompterFor(ctx, inv.flag("yes"))
	if ask == nil && !inv.flag("yes") {
		return clierr.Usage("kelso browser setup asks before it changes anything: run it in a terminal, or add --yes")
	}
	name := inv.str("name")
	if name == "" {
		name = defaultWorkerName(o.machine)
		if ask != nil {
			if name, err = ask.text("The worker's name", name, checkWorkerName); err != nil {
				return err
			}
		}
	}
	if err := checkWorkerName(name); err != nil {
		return clierr.Usage("--name: " + err.Error())
	}
	o.names = namesOf(name)
	if _, set := inv.intFlag("browsers"); !set && ask != nil {
		n, err := ask.text("How many browsers at once", strconv.Itoa(o.browsers), func(v string) error {
			if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 16 {
				return errors.New("a number from 1 to 16")
			}
			return nil
		})
		if err != nil {
			return err
		}
		o.browsers, _ = strconv.Atoi(n)
	}
	need := int64(o.browsers)*(o.memory+perBrowserExtra) + o.workerMemory + machineReserve
	free := docker.memory
	if f, ok := m.freeMemory(); ok && f < free {
		free = f
	}
	if free < need {
		return clierr.New("not_enough_memory", clierr.ExitOther,
			fmt.Sprintf("%d browsers of %s need %s with the worker and 1 GiB for the machine, and this machine has %s free",
				o.browsers, size(o.memory), size(need), size(free)),
			"choose fewer with --browsers or less memory for each with --memory")
	}
	if err := o.findWorker(ctx, m); err != nil {
		return err
	}

	inv.note("%s", o.plan(s.cfg.Gateway, need, free))
	if ask != nil {
		if ok, err := ask.yes("Go on", true); err != nil {
			return err
		} else if !ok {
			return errCancelled
		}
	}

	inv.note("Building the images from %s; the first time takes some minutes.", o.source)
	day := inv.env.Now().UTC().Format(time.DateOnly)
	for _, target := range []struct{ stage, tag string }{{"browser", browserImage}, {"worker", workerImage}} {
		if _, err := m.docker(ctx, nil, "build", "--quiet", "--build-arg", "DAY="+day, "-f", filepath.Join(o.source, "browser", "image", "Dockerfile"),
			"--target", target.stage, "-t", target.tag, o.source); err != nil {
			return fmt.Errorf("the image %s: %w", target.tag, err)
		}
	}
	for _, v := range []string{o.names.state, o.names.sockets} {
		if _, err := m.docker(ctx, nil, "volume", "inspect", v); err == nil {
			continue
		}
		if _, err := m.docker(ctx, nil, "volume", "create", "--label", browserHostLabel+"="+o.names.name, v); err != nil {
			return err
		}
	}
	if o.again {
		// It ends its browsers first, each after its moment to write its profile.
		inv.note("Stopping the worker that runs now; its browsers end first.")
		if _, err := m.docker(ctx, nil, "stop", "--time", "60", o.names.container); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "rm", o.names.container); err != nil {
			return err
		}
	}
	key, err := m.docker(ctx, nil, append(append([]string{"run", "--rm", "--name", o.names.container + "-key"}, o.stepLimits()...), workerImage, "-key")...)
	if err != nil {
		return fmt.Errorf("the worker's key: %w", err)
	}
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, "brk_") || strings.ContainsAny(key, " \n") {
		return fmt.Errorf("the worker's key: an answer that is no key id")
	}
	o.enrolled, err = o.isEnrolled(ctx, m)
	if err != nil {
		return err
	}
	res := setupResult{Name: o.names.name, Container: o.names.container, State: o.names.state, Shared: o.shared, Browsers: o.browsers}
	if !o.enrolled {
		if res.Host, err = inv.enrolWorker(ctx, s, m, o, key); err != nil {
			return err
		}
		res.Enrolled = true
	}
	if res.Sandbox, err = inv.startWorker(ctx, m, o); err != nil {
		return err
	}
	if res.Sandbox {
		inv.note("The worker %s runs, and Chromium's own sandbox works here.", o.names.name)
	} else {
		inv.note("The worker %s runs. Chromium's own sandbox doesn't work on this machine, so each browser runs without it, "+
			"in its container only.", o.names.name)
	}
	inv.note("Next: a profile to sign in with. kelso can't make one on this worker yet; this command goes on to it once it can.")
	return inv.print(res, nil)
}

// dockerInfo is what setup needs to know of Docker.
type dockerInfo struct {
	memory int64 // of the machine that Docker runs on
}

// checkDocker checks that Docker answers, is version 28 or later, runs on amd64 or arm64, and is reached through its
// default socket, which is the one the worker gets.
func checkDocker(ctx context.Context, inv *invocation, m machine) (dockerInfo, error) {
	if h := inv.env.Getenv("DOCKER_HOST"); h != "" && h != "unix://"+dockerSocket {
		return dockerInfo{}, clierr.New("docker_socket", clierr.ExitOther,
			"DOCKER_HOST names another Docker than the one at "+dockerSocket+", which the worker would reach",
			"run kelso browser setup with Docker's default socket")
	}
	v, err := m.docker(ctx, nil, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return dockerInfo{}, clierr.New("docker_unavailable", clierr.ExitOther, "Docker doesn't answer: "+err.Error(),
			"start Docker, or install Docker 28 or later; kelso installs nothing and changes none of Docker's settings")
	}
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	if n, err := strconv.Atoi(major); err != nil || n < minDocker {
		return dockerInfo{}, clierr.New("docker_too_old", clierr.ExitOther, "Docker "+output.Clean(strings.TrimSpace(v))+" is older than 28",
			"update Docker, then run this again")
	}
	host, err := m.docker(ctx, nil, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err == nil && strings.TrimSpace(host) != "unix://"+dockerSocket {
		return dockerInfo{}, clierr.New("docker_socket", clierr.ExitOther,
			"Docker's current context is reached at "+output.Clean(strings.TrimSpace(host))+", not at "+dockerSocket+", which the worker would get",
			"this first version needs Docker's default socket")
	}
	info, err := m.docker(ctx, nil, "info", "--format", "{{.Architecture}} {{.MemTotal}}")
	if err != nil {
		return dockerInfo{}, err
	}
	arch, mem, _ := strings.Cut(strings.TrimSpace(info), " ")
	if arch != "x86_64" && arch != "aarch64" && arch != "amd64" && arch != "arm64" {
		return dockerInfo{}, clierr.New("docker_architecture", clierr.ExitOther, "Docker runs on "+output.Clean(arch)+"; the worker needs amd64 or arm64", "")
	}
	total, err := strconv.ParseInt(mem, 10, 64)
	if err != nil {
		return dockerInfo{}, fmt.Errorf("docker info: no memory in %q", output.Clean(info))
	}
	return dockerInfo{memory: total}, nil
}

// browserSource is the checkout of kelso that the images are built from: --source, or the one the working directory is
// in. Without one there is nothing to build from, as no image is published yet.
func (inv *invocation) browserSource() (string, error) {
	if dir := inv.str("source"); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil || !isKelsoCheckout(abs) {
			return "", clierr.Usage("--source: " + dir + " is no checkout of kelso (no browser/image/Dockerfile and go.work)")
		}
		return abs, nil
	}
	getwd := inv.env.Getwd
	if getwd == nil {
		getwd = os.Getwd
	}
	wd, err := getwd()
	if err != nil {
		return "", err
	}
	for dir := wd; ; dir = filepath.Dir(dir) {
		if isKelsoCheckout(dir) {
			return dir, nil
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return "", clierr.New("no_browser_image", clierr.ExitOther,
		"no image of kelso's browser worker is published yet, and this isn't a checkout of kelso to build one from",
		"run kelso browser setup in a checkout of kelso, or give one with --source DIR")
}

func isKelsoCheckout(dir string) bool {
	for _, f := range []string{"go.work", filepath.Join("browser", "image", "Dockerfile")} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func checkWorkerName(name string) error {
	if !workerNameRE.MatchString(name) {
		return errors.New("a name of lower-case letters, digits and hyphens, at most 63, that begins with a letter or digit")
	}
	return nil
}

// defaultWorkerName is the machine's name as a worker's name, or "browser".
func defaultWorkerName(machine string) string {
	name, _, _ := strings.Cut(strings.ToLower(machine), ".")
	name = strings.Trim(notInName.ReplaceAllString(name, "-"), "-")
	if len(name) > 63 {
		name = strings.TrimRight(name[:63], "-")
	}
	if checkWorkerName(name) != nil {
		return "browser"
	}
	return name
}

// findWorker finds what setup made for this name before, and refuses a name that another worker here has.
func (o *setupOptions) findWorker(ctx context.Context, m machine) error {
	out, err := m.docker(ctx, nil, "ps", "-a", "--filter", "label="+browserHostLabel+"="+o.names.name,
		"--format", `{{.Names}}	{{.Label "`+browserSetupLabel+`"}}`)
	if err != nil {
		return err
	}
	for line := range strings.Lines(out) {
		c, state, _ := strings.Cut(strings.TrimSpace(line), "\t")
		switch {
		case c == o.names.container && state == o.names.state:
			o.again = true
		case c == o.names.container || state != "":
			return clierr.New("worker_name_taken", clierr.ExitOther,
				"another worker on this Docker has the name "+o.names.name+" (its container "+output.Clean(c)+")",
				"choose another name with --name: a worker that starts ends every browser of its name")
		}
	}
	if _, err := m.docker(ctx, nil, "volume", "inspect", o.names.state); err == nil {
		o.hasState = true
	}
	if !o.again {
		// A container of that name that setup didn't make.
		if _, err := m.docker(ctx, nil, "container", "inspect", o.names.container); err == nil {
			return clierr.New("worker_name_taken", clierr.ExitOther, "a container "+o.names.container+" is there that kelso browser setup didn't make",
				"choose another name with --name")
		}
	}
	return nil
}

// plan says what setup makes, before it makes anything.
func (o *setupOptions) plan(gateway string, need, free int64) string {
	var b strings.Builder
	kind := "your personal worker"
	if o.shared {
		kind = "a shared worker"
	}
	if o.again {
		fmt.Fprintf(&b, "The worker %s is here already. kelso browser setup builds its images again and starts it anew; its key, "+
			"its memory and its profiles stay.\n", o.names.name)
	} else {
		fmt.Fprintf(&b, "kelso browser setup makes, on this machine's Docker:\n")
		fmt.Fprintf(&b, "  - the images %s and %s, built from %s: about 2 GB, and Docker's build cache;\n", browserImage, workerImage, o.source)
		fmt.Fprintf(&b, "  - the volumes %s (the worker's key, certificate and memory) and %s;\n", o.names.state, o.names.sockets)
		fmt.Fprintf(&b, "  - the container %s, which Docker starts again after a restart. It gets Docker's socket, and whoever has "+
			"that is root on a Linux machine: a machine or a Docker for this purpose is best.\n", o.names.container)
		fmt.Fprintf(&b, "It enrols the worker with %s as %s %s, on the machine %s.\n", gateway, kind, o.names.name, o.machine)
		if o.hasState {
			fmt.Fprintf(&b, "The volume %s is here from before, with the worker's key and memory: it goes on as the same worker.\n", o.names.state)
		}
	}
	fmt.Fprintf(&b, "Up to %d browsers at once, %s each, take %s with the worker and 1 GiB for the machine; %s is free.\n",
		o.browsers, size(o.memory), size(need), size(free))
	b.WriteString("It opens no port, publishes nothing, and changes none of Docker's settings.")
	return b.String()
}

// stepLimits are the limits of the short containers that make the key and enrol the worker.
func (o *setupOptions) stepLimits() []string {
	return []string{"--label", browserHostLabel + "=" + o.names.name, "--memory", "128m", "--memory-swap", "128m", "--pids-limit", "64",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--mount", "type=volume,src=" + o.names.state + ",dst=" + workerStateDir}
}

// isEnrolled reports whether the worker's state has its gateway, which enrolment writes last.
func (o *setupOptions) isEnrolled(ctx context.Context, m machine) (bool, error) {
	_, err := m.docker(ctx, nil, append(append([]string{"run", "--rm", "--name", o.names.container + "-look"}, o.stepLimits()...),
		"--entrypoint", "test", workerImage, "-e", workerStateDir+"/gateway.json")...)
	switch {
	case err == nil:
		return true, nil
	case exitCode(err) == 1:
		return false, nil
	default:
		return false, err
	}
}

var enrolledAs = regexp.MustCompile(`(?m)^enrolled as (brh_[A-Za-z0-9_-]+) in wsp_[A-Za-z0-9_-]+$`)

// enrolWorker makes a local join token for the worker's key and hands it to the worker without showing it.
func (inv *invocation) enrolWorker(ctx context.Context, s *session, m machine, o setupOptions, key string) (string, error) {
	scope := api.BrowserHostTokenRequestScope("personal")
	if o.shared {
		scope = "shared"
	}
	body := api.CreateBrowserHostTokenJSONRequestBody{Name: o.names.name, Scope: scope, Machine: &o.machine, Key: &key}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/browser-hosts/join-tokens", nil, body,
		fmt.Sprintf("Create a join token for the browser worker %s on %s", o.names.name, o.machine))
	if err != nil {
		return "", err
	}
	r, err := s.admin().CreateBrowserHostTokenWithResponse(ctx, &api.CreateBrowserHostTokenParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return "", err
	}
	tok := r.JSON201
	inv.secrets = append(inv.secrets, tok.Token)
	if !tok.Local {
		return "", errors.New("the gateway made a token to paste, not one for this machine's worker")
	}
	if s.trust != nil {
		last := s.trust.Last()
		gid, derr := base64.RawURLEncoding.DecodeString(tok.GatewayIdentity)
		if last == nil || derr != nil || !gatewayid.EqualGID(gid, last.Checked.GID) {
			return "", clierr.New(gwtrust.CodeIdentityChanged, clierr.ExitDenied,
				"the join token names another gateway identity than the one this CLI verified", "check the gateway with its operator")
		}
	}
	args := append(append([]string{"run", "--rm", "-i", "--name", o.names.container + "-enrol", "--network", "host"}, o.stepLimits()...),
		workerImage, "-enrol", "-gateway", tok.GatewayUrl, "-gateway-identity", tok.GatewayIdentity, "-trust-bundle-hash", tok.TrustBundleHash)
	if s.cfg.TLSBindingOnly {
		args = append(args, "-binding-only")
	}
	out, err := m.docker(ctx, strings.NewReader(tok.Token+"\n"), args...)
	if err != nil {
		return "", clierr.New("enrolment_failed", clierr.ExitOther, "the worker didn't enrol: "+err.Error(),
			"run kelso browser setup again; the token it made expires by itself within ten minutes, and only this worker's key can use it")
	}
	id := enrolledAs.FindStringSubmatch(out)
	if id == nil {
		return "", errors.New("the worker's enrolment ended without saying as what")
	}
	inv.note("The worker is enrolled as %s.", id[1])
	return id[1], nil
}

// startWorker starts the worker's container and waits until it runs: it tries Chromium's sandbox first, which can take
// a minute. It reports whether the sandbox works.
func (inv *invocation) startWorker(ctx context.Context, m machine, o setupOptions) (bool, error) {
	gid, err := m.socketGroup()
	if err != nil {
		return false, fmt.Errorf("docker's socket: %w", err)
	}
	mem := strconv.FormatInt(o.workerMemory, 10)
	// On the machine's network, so that it reaches a gateway on this machine too and knows the machine's addresses,
	// which it refuses to browsers (38 Where the worker runs).
	if _, err := m.docker(ctx, nil, "run", "-d", "--name", o.names.container, "--restart", "unless-stopped",
		"--label", browserHostLabel+"="+o.names.name, "--label", browserSetupLabel+"="+o.names.state, "--network", "host",
		"--group-add", strconv.FormatUint(uint64(gid), 10), "--mount", "type=bind,src="+dockerSocket+",dst="+dockerSocket,
		"--mount", "type=volume,src="+o.names.state+",dst="+workerStateDir,
		"--mount", "type=volume,src="+o.names.sockets+",dst="+workerSocketsDir,
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", mem, "--memory-swap", mem, "--pids-limit", "256", "--stop-timeout", "60",
		"--log-opt", "max-size=10m", "--log-opt", "max-file=3",
		workerImage, "-name", o.names.name, "-image", browserImage, "-socket-volume", o.names.sockets,
		"-memory", strconv.FormatInt(o.memory, 10), "-slots", strconv.Itoa(o.browsers)); err != nil {
		return false, fmt.Errorf("the worker's container: %w", err)
	}
	for end := inv.env.Now().Add(3 * time.Minute); ; {
		logs, _ := m.docker(ctx, nil, "logs", o.names.container)
		if sandbox, ok := workerRuns(logs); ok {
			return sandbox, nil
		}
		running, err := m.docker(ctx, nil, "inspect", "--format", "{{.State.Running}}", o.names.container)
		if err != nil || strings.TrimSpace(running) != "true" || inv.env.Now().After(end) {
			what := "the worker doesn't start"
			if err == nil && strings.TrimSpace(running) == "true" {
				what = "the worker doesn't say within three minutes that it runs"
			}
			return false, clierr.New("worker_not_running", clierr.ExitOther, what+"; it said:\n"+output.Clean(tail(logs, 2000)),
				"see `docker logs "+o.names.container+"`; kelso browser setup repairs it when run again")
		}
		if err := inv.env.Sleep(ctx, time.Second); err != nil {
			return false, err
		}
	}
}

// workerRuns finds the line in which the worker says that it runs, and whether Chromium's sandbox works.
func workerRuns(logs string) (sandbox, ok bool) {
	for line := range strings.Lines(logs) {
		var l struct {
			Msg     string `json:"msg"`
			Sandbox bool   `json:"sandbox"`
		}
		if json.Unmarshal([]byte(line), &l) == nil && l.Msg == "kelso-browserd runs" {
			return l.Sandbox, true
		}
	}
	return false, false
}

// removeResult is what `kelso browser remove` prints.
type removeResult struct {
	Name     string   `json:"name"`
	Profiles []string `json:"profiles"`
	Deleted  bool     `json:"profiles_deleted"`
}

func runBrowserRemove(ctx context.Context, inv *invocation) error {
	m := inv.machine()
	name := inv.str("name")
	if name == "" {
		out, err := m.docker(ctx, nil, "ps", "-a", "--filter", "label="+browserSetupLabel, "--format", `{{.Label "`+browserHostLabel+`"}}`)
		if err != nil {
			return err
		}
		names := slices.Compact(slices.Sorted(slices.Values(strings.Fields(out))))
		switch len(names) {
		case 0:
			return clierr.New("no_worker", clierr.ExitOther, "kelso browser setup made no worker on this Docker", "")
		case 1:
			name = names[0]
		default:
			return clierr.Usage("there are several workers here; say which with --name")
		}
	}
	if err := checkWorkerName(name); err != nil {
		return clierr.Usage("--name: " + err.Error())
	}
	n := namesOf(name)
	if label, err := m.docker(ctx, nil, "container", "inspect", "--format", `{{index .Config.Labels "`+browserSetupLabel+`"}}`, n.container); err != nil {
		if _, verr := m.docker(ctx, nil, "volume", "inspect", n.state); verr != nil {
			return clierr.New("no_worker", clierr.ExitOther, "there is no worker "+name+" on this Docker", "")
		}
	} else if strings.TrimSpace(label) != n.state {
		return clierr.New("not_setups_worker", clierr.ExitOther, "the container "+n.container+" isn't one that kelso browser setup made", "")
	}
	vols, err := m.docker(ctx, nil, "volume", "ls", "--quiet", "--filter", "label="+browserHostLabel+"="+name)
	if err != nil {
		return err
	}
	var profiles []string
	for v := range strings.Lines(vols) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(v), n.profilePrefix()); ok {
			profiles = append(profiles, p)
		}
	}
	slices.Sort(profiles) // Docker promises no order, and a person compares the list with the one in kelso
	ask := inv.prompterFor(ctx, inv.flag("yes"))
	if ask == nil && !inv.flag("yes") && !inv.flag("delete_profiles") {
		return clierr.Usage("kelso browser remove asks before it changes anything: run it in a terminal, or add --yes")
	}
	inv.note("kelso browser remove stops the worker %s (its browsers end first) and removes its container.", name)
	del := inv.flag("delete_profiles")
	if len(profiles) == 0 {
		inv.note("It holds no profile here. Its key and memory stay in %s, so that kelso browser setup brings it back, unless you delete them.", n.state)
	} else {
		inv.note("Its %d profile(s) stay, with their sign-ins and the worker's key, so that kelso browser setup brings them back, "+
			"unless you delete them: %s.", len(profiles), strings.Join(profiles, ", "))
	}
	if ask != nil {
		if ok, err := ask.yes("Remove the worker "+name, true); err != nil {
			return err
		} else if !ok {
			return errCancelled
		}
		if !del {
			what := "Also delete its key and memory"
			if len(profiles) != 0 {
				what = fmt.Sprintf("Also delete the data of its %d profile(s), their sign-ins, and the worker's key and memory", len(profiles))
			}
			if del, err = ask.yes(what, false); err != nil {
				return err
			}
		}
	}
	if _, err := m.docker(ctx, nil, "container", "inspect", n.container); err == nil {
		if _, err := m.docker(ctx, nil, "stop", "--time", "60", n.container); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "rm", n.container); err != nil {
			return err
		}
	}
	// What the worker's sessions left behind, if a browser outlived it; never a volume, which may be a profile.
	label := "label=" + browserHostLabel + "=" + name
	for _, kind := range []struct{ list, remove []string }{
		{[]string{"container", "ls", "--all", "--quiet", "--filter", label}, []string{"container", "rm", "--force"}},
		{[]string{"network", "ls", "--quiet", "--filter", label}, []string{"network", "rm"}},
	} {
		ids, err := m.docker(ctx, nil, kind.list...)
		if err != nil {
			return err
		}
		if f := strings.Fields(ids); len(f) != 0 {
			if _, err := m.docker(ctx, nil, append(kind.remove, f...)...); err != nil {
				return err
			}
		}
	}
	remove := []string{n.sockets}
	if del {
		remove = append(remove, n.state)
		for _, p := range profiles {
			remove = append(remove, n.profilePrefix()+p)
		}
	}
	for _, v := range remove {
		if _, err := m.docker(ctx, nil, "volume", "inspect", v); err != nil {
			continue
		}
		if _, err := m.docker(ctx, nil, "volume", "rm", v); err != nil {
			return err
		}
	}
	if del {
		inv.note("The worker %s and its data are gone from this machine. In kelso it stays listed until somebody withdraws it "+
			"or says that it doesn't come back.", name)
	} else {
		inv.note("The worker %s is stopped and removed. Its key, memory and profiles stay in Docker's volumes; in kelso it stays "+
			"listed, offline.", name)
	}
	inv.note("The images %s and %s stay; docker image rm removes them.", browserImage, workerImage)
	if profiles == nil {
		profiles = []string{}
	}
	return inv.print(removeResult{Name: name, Profiles: profiles, Deleted: del}, nil)
}

// parseBytes reads a size such as 2g, 512m or 1073741824.
func parseBytes(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	mult := int64(1)
	for suffix, m := range map[string]int64{"k": 1 << 10, "m": 1 << 20, "g": 1 << 30} {
		if t, ok := strings.CutSuffix(s, suffix); ok {
			s, mult = t, m
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > (1<<50)/mult {
		return 0, errors.New("not a size")
	}
	return n * mult, nil
}

// size is a size for people, in GiB or MiB.
func size(n int64) string {
	if n >= 1<<30 {
		return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GiB"
	}
	return strconv.FormatInt(n>>20, 10) + " MiB"
}
