package app

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/netguard"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// `kelso browser setup` and `kelso browser remove`: kelso's own browser worker on this machine's Docker
// (docs/design/38-browser-host.md, Setting up).

func init() {
	register(&command{
		name: "browser setup",
		summary: "Set up kelso's browser worker on this machine's Docker, or repair and update the one that is here " +
			"(top-level sign-in and a passkey step-up); it says what it makes first",
		examples: []string{
			"kelso browser setup",
			"kelso browser setup --name office --shared --browsers 3",
			"kelso browser setup --source ~/src/kelso --memory 3g --yes",
			"kelso browser setup --ca-file /etc/ssl/private-ca.pem",
			"kelso browser setup --private-hosts nas.home.example,192.168.1.10",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "the worker's name in kelso and on this Docker (default: this machine's)"},
			{Name: "shared", Kind: argv.Bool, Help: "a shared worker, which owners and admins manage (default: your personal one)"},
			{Name: "browsers", Kind: argv.Int, Help: "how many browsers may run at once (default 2, or what the worker here has)"},
			{Name: "memory", Kind: argv.String, Help: "the memory of one browser, e.g. 2g (default 2g, or what the worker here has)"},
			{Name: "worker-memory", Kind: argv.String, Help: "the memory of the worker itself, e.g. 256m (default 256m, or what the worker here has)"},
			{Name: "ca-file", Kind: argv.String, Help: "the CA (PEM) of the gateway's TLS certificate, when only this machine trusts it"},
			{Name: "private-hosts", Kind: argv.List, Help: "hosts in your own network, by name or address, that a browser here may reach once a profile names them too: " +
				"whoever drives the browser, an agent too, then reaches these devices and pages (default none; added to what the worker here has; \"\" takes them all back)"},
			{Name: "enrol-again", Kind: argv.Bool, Help: "enrol this active worker again, keeping its key, memory and profiles"},
			{Name: "interrupt-sign-in", Kind: argv.Bool, Help: "update even while a person signs in; their browser ends"},
			{Name: "gateway", Kind: argv.String, Help: "sign in to this gateway before setup, as in kelso login"},
			{Name: "gateway-identity", Kind: argv.String, Help: "expected gateway identity, carried by the installation or account page"},
			{Name: "tls-binding-only", Kind: argv.Bool, Help: "trust the gateway TLS key through its pinned identity, as in kelso login"},
			{Name: "source", Kind: argv.String, Help: "a checkout of kelso to build the images from (default: the one this runs in)"},
			{Name: "yes", Kind: argv.Bool, Help: "ask nothing: the flags and the defaults answer"},
			{Name: "no-browser", Kind: argv.Bool, Help: "open no browser for a passkey: paste the top-level sign-in's code instead, as over ssh"},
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
			{Name: "delete-profiles", Kind: argv.Bool, Help: "also delete the profiles' data, their sign-ins and the worker's key; on a terminal it asks, with no as the default"},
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
	browserSetupLabel   = "com.viakelso.browser.setup"
	browserReadLabel    = "com.viakelso.browser.setup.read"
	setupGatewayLabel   = "com.viakelso.browser.setup.gateway"
	setupIdentityLabel  = "com.viakelso.browser.setup.gateway-identity"
	setupWorkspaceLabel = "com.viakelso.browser.setup.workspace" //nolint:gosec // G101: a Docker label name, not a credential
	setupUserLabel      = "com.viakelso.browser.setup.user"
	browserImage        = "kelso-browser"
	workerImage         = "kelso-browserd"
	workerStateDir      = "/var/lib/kelso-browserd" // browser/image/Dockerfile
	workerSocketsDir    = "/run/kelso-browser"
	// Each browser has its transfer folder (512 MiB) and its egress proxy (512 MiB) beside its own memory
	// (browser/internal/containers), and the machine keeps 1 GiB (38 Setting up).
	perBrowserExtra = 1 << 30
	machineReserve  = 1 << 30
	minDocker       = 28
	maxCAFile       = 1 << 20
)

var (
	workerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	notInName    = regexp.MustCompile(`[^a-z0-9-]+`)
	// goos is the system this runs on; tests set another.
	goos = runtime.GOOS
	// workerStarts is how long setup waits for the worker to say that it runs: Chromium's sandbox is tried first.
	workerStarts = 3 * time.Minute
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

// steps are the short containers that setup runs for a worker, by the end of their names.
var steps = []string{"-key", "-look", "-ca", "-enrol"}

// enrolment is the worker's gateway.json (browser/cmd/kelso-browserd): with what it is enrolled.
type enrolment struct {
	Gateway         string `json:"gateway"`
	GatewayIdentity string `json:"gateway_identity"`
	Host            string `json:"host"`
	Workspace       string `json:"workspace"`
}

// anew is why a worker is enrolled anew under its name, with a new key.
type anew int

const (
	anewNot      anew = iota
	anewGone          // said not to come back: its name is free
	anewWithdraw      // withdrawn: it is said not to come back first
	anewLostKey       // in kelso, from this machine, but its key isn't on this Docker: as withdrawn
)

// setupOptions are the answers of a setup.
type setupOptions struct {
	names                workerNames
	shared               bool
	browsers             int
	memory, workerMemory int64
	now                  *current // what the worker that runs here has, when there is one
	caPEM                []byte
	private              []string // hosts that may have a private address
	images               browserSetupImages
	machine              string // the machine's name, which the join token and its step-up name
	again, hasState      bool
	enrolled             *enrolment
	record               *api.BrowserHost // its record in kelso
	anew                 anew
	context, previous    setupContext
	replacePending       bool
	deferred             bool
	enrolAgain           bool
}

type setupContext struct {
	gateway, identity, workspace, user string
}

func contextOf(labels map[string]string) setupContext {
	return setupContext{labels[setupGatewayLabel], labels[setupIdentityLabel], labels[setupWorkspaceLabel], labels[setupUserLabel]}
}

func (c setupContext) same(other setupContext) bool {
	return c.identity != "" && c.workspace != "" && c.user != "" && c.identity == other.identity && c.workspace == other.workspace && c.user == other.user
}

func (c setupContext) description() string {
	if c.gateway == "" || c.identity == "" || c.workspace == "" || c.user == "" {
		return "an unknown context"
	}
	return fmt.Sprintf("gateway %s (identity %s), workspace %s, user %s", output.Clean(c.gateway), output.Clean(c.identity), output.Clean(c.workspace), output.Clean(c.user))
}

// Volume names do not establish ownership: another tool may have made a volume under the same name.
func volumeLabels(ctx context.Context, m machine, volume, worker string) (map[string]string, bool, error) {
	out, err := m.docker(ctx, nil, "volume", "inspect", "--format", "{{json .Labels}}", volume)
	var failure *dockerError
	if errors.As(err, &failure) && exitCode(err) == 1 && strings.Contains(strings.ToLower(failure.said), "no such volume") {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(out), &labels); err != nil {
		return nil, false, fmt.Errorf("the labels of volume %s can't be read", volume)
	}
	if labels[browserHostLabel] != worker {
		return nil, true, clierr.New("volume_not_yours", clierr.ExitOther,
			"the volume "+volume+" isn't labelled as belonging to worker "+worker+"; it is left alone", "choose another worker with --name")
	}
	return labels, true, nil
}

func requireVolume(ctx context.Context, m machine, volume, worker string) error {
	_, exists, err := volumeLabels(ctx, m, volume, worker)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("the volume %s no longer exists; run setup again", volume)
	}
	return nil
}

// current are the limits of the worker that runs here.
type current struct {
	browsers             int
	memory, workerMemory int64
	private              []string
}

// budget is the memory that a worker with these limits may take, with the machine's own.
func budget(browsers int, memory, workerMemory int64) int64 {
	return int64(browsers)*(memory+perBrowserExtra) + workerMemory + machineReserve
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
	Next      string `json:"next"`
	Sandbox   bool   `json:"sandbox"`
}

// onLinux refuses every other system first: the worker needs Docker's own socket and the host's network.
func onLinux() error {
	switch goos {
	case "linux":
		return nil
	case "darwin":
		return clierr.New("unsupported_system", clierr.ExitOther, "the browser worker needs a Linux machine for now; the gateway can stay on this Mac",
			"run kelso browser setup on a Linux machine with Docker")
	}
	return clierr.New("unsupported_system", clierr.ExitOther, "the browser worker needs a Linux machine for now; the gateway can stay where it is",
		"run kelso browser setup on a Linux machine with Docker")
}

func runBrowserSetup(ctx context.Context, inv *invocation) error {
	if err := onLinux(); err != nil {
		return err
	}
	m := inv.machine()
	o := setupOptions{shared: inv.flag("shared")}
	browsers, browsersSet := inv.intFlag("browsers")
	if browsersSet && (browsers < 1 || browsers > 16) {
		return clierr.Usage("--browsers must be 1 to 16")
	}
	var memory, workerMemory int64
	var err error
	if v := inv.str("memory"); v != "" {
		if memory, err = parseBytes(v); err != nil || memory < 512<<20 {
			return clierr.Usage("--memory must be a size of at least 512m, e.g. 2g")
		}
	}
	if v := inv.str("worker_memory"); v != "" {
		if workerMemory, err = parseBytes(v); err != nil || workerMemory < 128<<20 {
			return clierr.Usage("--worker-memory must be a size of at least 128m, e.g. 256m")
		}
	}
	private, privateSet := inv.listFlag("private_hosts")
	for i, h := range private {
		if private[i], err = netguard.CheckHost(strings.ToLower(h)); err != nil {
			return clierr.Usage(fmt.Sprintf("--private-hosts: %q is no host: give names or addresses, without a port, a path or a *", output.Clean(h)))
		}
	}
	if f := inv.str("ca_file"); f != "" {
		if o.caPEM, err = readCAFile(f); err != nil {
			return err
		}
	}
	if o.machine, err = m.hostname(); err != nil {
		return err
	}
	docker, err := checkDocker(ctx, inv, m, true)
	if err != nil {
		return err
	}
	if o.images, err = inv.browserImages(); err != nil {
		return err
	}
	if err := inv.browserSetupLogin(ctx); err != nil {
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
	// Before the plan and before any build: it looks the worker up in kelso, and enrolling takes the top level too.
	if err := inv.topLevel(ctx, s, "to look the worker up in kelso and to enrol it"); err != nil {
		return err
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
	if err := o.findWorker(ctx, m); err != nil {
		return err
	}
	me, err := s.admin().GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return err
	}
	hr, err := s.admin().ListBrowserHostsWithResponse(ctx, &api.ListBrowserHostsParams{IncludeRemoved: ptrTo(true)})
	if err := check(hr, err, http.StatusOK); err != nil {
		return err
	}
	hosts := hr.JSON200.Items
	o.context = setupContext{gateway: s.cfg.Gateway, workspace: me.JSON200.Workspace, user: me.JSON200.Principal}
	if s.trust != nil && s.trust.Last() != nil {
		o.context.identity = base64.RawURLEncoding.EncodeToString(s.trust.Last().Checked.GID)
	}
	if o.context.identity == "" {
		return errors.New("the gateway's identity hasn't been verified")
	}
	o.enrolAgain = inv.flag("enrol_again")
	if o.enrolAgain && !o.hasState {
		return clierr.Usage("--enrol-again needs this worker's completed, active enrolment")
	}
	for i := range hosts {
		if h := &hosts[i]; h.Name == name && h.Status != api.BrowserHostStatusGone {
			if err := personalHostOwner(h, me.JSON200.Principal); err != nil {
				return err
			}
		}
	}
	// gateway.json can be read once the worker's image is there; a setup that finds a state without it reads it after
	// the build, before it changes the worker.
	looked := false
	if o.hasState && imageThere(ctx, m, o.images.worker) {
		if o.enrolled, err = o.readEnrolment(ctx, m); err != nil {
			return err
		}
		looked = true
	}
	o.deferred = o.hasState && !looked
	if looked || !o.hasState {
		if err := o.decide(inv, s, hosts, me.JSON200); err != nil {
			return err
		}
	}
	o.replacePending = o.hasState && o.enrolled == nil && !o.previous.same(o.context)
	if looked && o.enrolAgain && (o.enrolled == nil || o.record == nil || o.record.Status != api.BrowserHostStatusActive) {
		return clierr.Usage("--enrol-again needs this worker's completed, active enrolment; otherwise use kelso browser setup without that flag")
	}
	if o.again {
		if o.now, err = o.current(ctx, m); err != nil {
			return err
		}
	}
	o.browsers, o.memory, o.workerMemory = 2, 2<<30, 256<<20
	if o.now != nil {
		o.browsers, o.memory, o.workerMemory = o.now.browsers, o.now.memory, o.now.workerMemory
		o.private = o.now.private
	}
	if privateSet {
		if len(private) == 0 {
			o.private = nil
		}
		for _, h := range private {
			if !slices.Contains(o.private, h) {
				o.private = append(slices.Clip(o.private), h)
			}
		}
	}
	if browsersSet {
		o.browsers = browsers
	}
	if memory != 0 {
		o.memory = memory
	}
	if workerMemory != 0 {
		o.workerMemory = workerMemory
	}
	if !browsersSet && ask != nil && o.now == nil {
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
	need := budget(o.browsers, o.memory, o.workerMemory)
	free := docker.memory
	if f, ok := m.freeMemory(); ok {
		if o.now != nil { // what the worker here takes is free once it is replaced
			f += budget(o.now.browsers, o.now.memory, o.now.workerMemory) - machineReserve
		}
		free = min(free, f)
	}
	if free < need {
		return clierr.New("not_enough_memory", clierr.ExitOther,
			fmt.Sprintf("%d browsers of %s need %s with the worker and 1 GiB for the machine, and this machine has %s free",
				o.browsers, size(o.memory), size(need), size(free)),
			"choose fewer with --browsers or less memory for each with --memory")
	}

	for _, line := range o.plan(s.cfg.Gateway, need, free) {
		inv.note("%s", line)
	}
	if o.again {
		inv.note("Updating ends active browsers. A person signing in is allowed to finish first, unless --interrupt-sign-in is given. A page opened during the update may need to be opened again.")
	}
	if ask != nil {
		if ok, err := ask.yes("Go on", true); err != nil {
			return err
		} else if !ok {
			return errCancelled
		}
	}

	if err := o.images.prepare(ctx, inv, m); err != nil {
		return err
	}
	if o.hasState {
		if err := inv.stopEnrolment(ctx, m, o.names); err != nil {
			return err
		}
		if o.enrolled, err = o.readEnrolment(ctx, m); err != nil {
			return err
		}
		// The helper may have completed while the person answered or the images built. Its gateway record is new too.
		hr, err = s.admin().ListBrowserHostsWithResponse(ctx, &api.ListBrowserHostsParams{IncludeRemoved: ptrTo(true)})
		if err := check(hr, err, http.StatusOK); err != nil {
			return err
		}
		o.record, o.anew = nil, anewNot
		if err := o.decide(inv, s, hr.JSON200.Items, me.JSON200); err != nil {
			return err
		}
		o.replacePending = o.enrolled == nil && !o.previous.same(o.context)
		if o.enrolAgain && (o.enrolled == nil || o.record == nil || o.record.Status != api.BrowserHostStatusActive) {
			return clierr.Usage("--enrol-again needs this worker's completed, active enrolment")
		}
	}
	if err := inv.clearSteps(ctx, m, o.names, steps); err != nil {
		return err
	}
	if o.again {
		if err := inv.waitForSignIn(ctx, s, o.record); err != nil {
			return err
		}
		// It ends its browsers first, each after its moment to write its profile.
		inv.note("Stopping the worker that runs now; its browsers end first.")
		if err := inv.waitForSignIn(ctx, s, o.record); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "stop", "--time", "60", o.names.container); err != nil {
			inv.note("The worker's clean stop was not confirmed; some profiles may not have been saved, so check their profile pages.")
			return err
		}
		ended, err := m.docker(ctx, nil, "container", "inspect", "--format", "{{.State.ExitCode}}", o.names.container)
		if err != nil || strings.TrimSpace(ended) != "0" {
			inv.note("The worker's clean stop was not confirmed; some profiles may not have been saved, so check their profile pages.")
		}
		if _, err := m.docker(ctx, nil, "rm", o.names.container); err != nil {
			return err
		}
	}
	if (o.anew != anewNot || o.replacePending) && o.hasState {
		// A new worker under the old name: its key, certificate and memory were the old one's.
		if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "volume", "rm", o.names.state); err != nil {
			return err
		}
		o.hasState, o.enrolled = false, nil
	}
	for _, v := range []string{o.names.state, o.names.sockets} {
		if _, exists, err := volumeLabels(ctx, m, v, o.names.name); err != nil {
			return err
		} else if exists {
			continue
		}
		args := []string{"volume", "create", "--label", browserHostLabel + "=" + o.names.name}
		if v == o.names.state {
			for _, label := range []string{setupGatewayLabel + "=" + o.context.gateway, setupIdentityLabel + "=" + o.context.identity,
				setupWorkspaceLabel + "=" + o.context.workspace, setupUserLabel + "=" + o.context.user} {
				args = append(args, "--label", label)
			}
		}
		if _, err := m.docker(ctx, nil, append(args, v)...); err != nil {
			return err
		}
		if _, exists, err := volumeLabels(ctx, m, v, o.names.name); err != nil {
			return err
		} else if !exists {
			return fmt.Errorf("the volume %s wasn't created", v)
		}
	}
	if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
		return err
	}
	key, err := m.docker(ctx, nil, o.step("-key", nil, "-key")...)
	if err != nil {
		return fmt.Errorf("the worker's key: %w", err)
	}
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, "brk_") || strings.ContainsAny(key, " \n") {
		return fmt.Errorf("the worker's key: an answer that is no key id")
	}
	if o.caPEM != nil {
		if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
			return err
		}
		if _, err := m.docker(ctx, strings.NewReader(string(o.caPEM)), o.step("-ca", []string{"--entrypoint", "sh"}, "-c",
			"cat >"+workerStateDir+"/ca.pem.new && mv "+workerStateDir+"/ca.pem.new "+workerStateDir+"/ca.pem")...); err != nil {
			return fmt.Errorf("the CA for the worker: %w", err)
		}
	}
	res := setupResult{Name: o.names.name, Container: o.names.container, State: o.names.state, Shared: o.shared, Browsers: o.browsers}
	if o.record != nil && o.anew == anewNot {
		res.Host, res.Shared = o.record.Id, o.record.Scope == api.BrowserHostScopeShared
	}
	if o.enrolled == nil || o.enrolAgain {
		// The top-level sign-in may have ended while the images were built: the touch comes now, when the token is due.
		if err := inv.topLevel(ctx, s, "to enrol the worker"); err != nil {
			return err
		}
		if o.anew == anewWithdraw || o.anew == anewLostKey {
			if err := inv.giveUp(ctx, s, o, ask); err != nil {
				return err
			}
		}
		if res.Host, err = inv.enrolWorker(ctx, s, m, o, key, ask); err != nil {
			return err
		}
		if o.enrolAgain && res.Host != o.record.Id {
			return errors.New("enrolling the retained key returned a different worker id; the worker was not started")
		}
		res.Enrolled = true
	}
	before, err := s.admin().GetBrowserHostWithResponse(ctx, res.Host)
	if err := check(before, err, http.StatusOK); err != nil {
		return err
	}
	if res.Sandbox, err = inv.startWorker(ctx, m, o); err != nil {
		return err
	}
	if err := inv.waitForWorker(ctx, s, m, o.names, res.Host, before.JSON200.LastConnection); err != nil {
		return err
	}
	if res.Sandbox {
		inv.note("The worker %s runs, and Chromium's own sandbox works here.", o.names.name)
	} else {
		inv.note("The worker %s runs. Chromium's own sandbox doesn't work on this machine, so each browser runs without it, "+
			"in its container only.", o.names.name)
	}
	res.Next = s.cfg.Gateway + "/connections/website?worker=" + url.QueryEscape(res.Host)
	inv.note("Next: connect a website account and sign in: %s", res.Next)
	if !inv.flag("no_browser") && inv.env.StdoutTTY && inv.env.OpenURL != nil {
		if err := inv.env.OpenURL(res.Next); err != nil {
			inv.note("The account page could not be opened; open the address above.")
		}
	}
	return inv.print(res, nil)
}

// readCAFile reads the CA of --ca-file: PEM certificates only.
func readCAFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the file the person names
	if err != nil {
		return nil, clierr.Usage("--ca-file: " + err.Error())
	}
	if len(b) > maxCAFile {
		return nil, clierr.Usage("--ca-file: larger than 1 MiB")
	}
	var out []byte
	for rest := b; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, clierr.Usage("--ca-file: a certificate that isn't valid: " + err.Error())
		}
		out = append(out, pem.EncodeToMemory(block)...)
	}
	if out == nil {
		return nil, clierr.Usage("--ca-file: no PEM certificate in " + path)
	}
	return out, nil
}

// topLevel makes sure of the top-level sign-in: on a terminal it signs in here with a passkey in the browser, without one
// it names the command.
func (inv *invocation) topLevel(ctx context.Context, s *session, why string) error {
	if s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
		return nil
	}
	if !inv.env.StdinTTY {
		return clierr.New("insufficient_scope", clierr.ExitDenied, "kelso browser setup needs the top-level sign-in "+why,
			"run `kelso login --admin` (a passkey in the browser, 15 minutes), then kelso browser setup again")
	}
	inv.note("kelso browser setup needs the top-level sign-in %s.", why)
	scope, err := topScope()
	if err != nil {
		return err
	}
	by := inv.topByLoopback
	if inv.pastesCode() {
		by = inv.topByPaste
	}
	flow, cb, err := by(ctx, s.client, scope, 0)
	if err != nil {
		return err
	}
	if err := s.client.FinishCodeFlow(ctx, flow, cb); err != nil {
		return err
	}
	inv.note("Signed in at the top level.")
	return nil
}

// dockerInfo is what setup needs to know of Docker.
type dockerInfo struct {
	memory int64 // of the machine that Docker runs on
}

// sameDocker refuses a Docker other than the one at the default socket, which the worker gets, and which both commands
// speak of as this machine's.
func sameDocker(ctx context.Context, inv *invocation, m machine) error {
	if h := inv.env.Getenv("DOCKER_HOST"); h != "" && h != "unix://"+dockerSocket {
		return clierr.New("docker_socket", clierr.ExitOther,
			"DOCKER_HOST names another Docker than the one at "+dockerSocket+", which is this machine's",
			"run this with Docker's default socket")
	}
	host, err := m.docker(ctx, nil, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err == nil && strings.TrimSpace(host) != "unix://"+dockerSocket {
		return clierr.New("docker_socket", clierr.ExitOther,
			"Docker's current context is reached at "+output.Clean(strings.TrimSpace(host))+", not at "+dockerSocket+", which is this machine's",
			"this first version needs Docker's default socket")
	}
	return nil
}

// checkDocker checks that Docker answers, is version 28 or later, runs on amd64 or arm64, is reached through its default
// socket, and, to build, has BuildKit's buildx.
func checkDocker(ctx context.Context, inv *invocation, m machine, build bool) (dockerInfo, error) {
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
	if err := sameDocker(ctx, inv, m); err != nil {
		return dockerInfo{}, err
	}
	if build {
		// Without it Docker's old builder sends the whole checkout, .git and every .env too, and then fails.
		if _, err := m.docker(ctx, nil, "buildx", "version"); err != nil {
			return dockerInfo{}, clierr.New("docker_buildx", clierr.ExitOther, "Docker has no buildx, which the images are built with",
				"install Docker's buildx plugin (docker-buildx-plugin, or docker-buildx with Ubuntu's docker.io), then run this again")
		}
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
	var others []string // a worker's browsers, or its own container if another tool made it
	for line := range strings.Lines(out) {
		c, state, _ := strings.Cut(strings.TrimSpace(line), "\t")
		switch {
		case c == o.names.container && state == o.names.state:
			o.again = true
		case c == o.names.container || state != "":
			return clierr.New("worker_name_taken", clierr.ExitOther,
				"another worker on this Docker has the name "+o.names.name+" (its container "+output.Clean(c)+")",
				"choose another name with --name: a worker that starts ends every browser of its name")
		case slices.ContainsFunc(steps, func(s string) bool { return c == o.names.container+s }):
		default:
			others = append(others, c)
		}
	}
	labels, exists, err := volumeLabels(ctx, m, o.names.state, o.names.name)
	if err != nil {
		return err
	}
	o.hasState, o.previous = exists, contextOf(labels)
	if _, _, err := volumeLabels(ctx, m, o.names.sockets, o.names.name); err != nil {
		return err
	}
	if !o.hasState && len(others) != 0 {
		return clierr.New("worker_name_taken", clierr.ExitOther, "browsers of another worker named "+o.names.name+" are on this Docker, one that "+
			"kelso browser setup didn't make (the container "+output.Clean(others[0])+")", "choose another name with --name: a worker that starts ends every browser of its name")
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

// stopEnrolment quiesces the only helper that writes gateway.json. Docker stop waits for its exit, including any
// final file replacement; the read after it then cannot race that helper's completion before a state reset.
func (inv *invocation) stopEnrolment(ctx context.Context, m machine, n workerNames) error {
	if err := requireVolume(ctx, m, n.state, n.name); err != nil {
		return err
	}
	name := n.container + "-enrol"
	label, err := m.docker(ctx, nil, "container", "inspect", "--format", `{{index .Config.Labels "`+browserHostLabel+`"}}`, name)
	var failure *dockerError
	if errors.As(err, &failure) && exitCode(err) == 1 && strings.Contains(strings.ToLower(failure.said), "no such container") {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(label) != n.name {
		return clierr.New("worker_name_taken", clierr.ExitOther, "the container "+name+" isn't labelled as belonging to worker "+n.name, "choose another worker with --name")
	}
	inv.note("Stopping the enrolment helper %s before checking its final state.", name)
	stopCtx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	_, err = m.docker(stopCtx, nil, "stop", "--time", "60", name)
	if errors.As(err, &failure) && exitCode(err) == 1 && strings.Contains(strings.ToLower(failure.said), "no such container") {
		return nil // --rm may have removed it between inspect and stop: its writer has ended
	}
	return err
}

// clearSteps removes what an interrupted setup left of its own short containers: one still enrolling holds the
// worker's state, and the next one would find it taken.
func (inv *invocation) clearSteps(ctx context.Context, m machine, n workerNames, suffixes []string) error {
	readers, err := m.docker(ctx, nil, "ps", "-a", "--filter", "label="+browserReadLabel+"="+n.state, "--format", "{{.Names}}")
	if err != nil {
		return err
	}
	containers := strings.Fields(readers)
	for _, s := range suffixes {
		containers = append(containers, n.container+s)
	}
	for _, c := range containers {
		label, err := m.docker(ctx, nil, "container", "inspect", "--format", `{{index .Config.Labels "`+browserHostLabel+`"}}`, c)
		if err != nil || strings.TrimSpace(label) != n.name {
			continue
		}
		inv.note("Removing %s, which an interrupted kelso browser setup left.", c)
		if _, err := m.docker(ctx, nil, "rm", "--force", c); err != nil {
			return err
		}
	}
	return nil
}

func imageThere(ctx context.Context, m machine, image string) bool {
	_, err := m.docker(ctx, nil, "image", "inspect", "--format", "{{.Id}}", image)
	return err == nil
}

// readEnrolment reads the worker's gateway.json, which enrolment writes last: nil when it isn't enrolled.
func (o *setupOptions) readEnrolment(ctx context.Context, m machine) (*enrolment, error) {
	if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
		return nil, err
	}
	args := o.step("-look", []string{"--entrypoint", "cat", "--label", browserReadLabel + "=" + o.names.state}, workerStateDir+"/gateway.json")
	for i, arg := range args {
		if arg == "--name" {
			args[i+1] += "-" + rand.Text()
			break
		}
	}
	out, err := m.docker(ctx, nil, args...)
	var failure *dockerError
	switch {
	case errors.As(err, &failure) && exitCode(err) == 1 && strings.Contains(failure.said, workerStateDir+"/gateway.json") && strings.Contains(failure.said, "No such file or directory"):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var e enrolment
	if err := json.Unmarshal([]byte(out), &e); err != nil || !strings.HasPrefix(e.Host, "brh_") {
		return nil, fmt.Errorf("the worker's gateway.json in %s can't be read", o.names.state)
	}
	return &e, nil
}

// decide compares the worker here with kelso. Another gateway's or another person's worker is never touched; one that was
// withdrawn, said not to come back, or lost its key here is enrolled anew after a yes.
func (o *setupOptions) decide(inv *invocation, s *session, hosts []api.BrowserHost, me *api.Me) error {
	other := func(what string) error {
		return clierr.New("worker_not_yours", clierr.ExitOther, "the worker "+o.names.name+" on this Docker "+what+"; kelso browser setup leaves it alone",
			"set up another with --name")
	}
	if e := o.enrolled; e != nil {
		gid, _ := base64.RawURLEncoding.DecodeString(e.GatewayIdentity)
		if e.Workspace != me.Workspace {
			return other("is enrolled with another workspace, at " + output.Clean(e.Gateway))
		}
		if s.trust != nil {
			if last := s.trust.Last(); last == nil || !gatewayid.EqualGID(gid, last.Checked.GID) {
				return other("is enrolled with another gateway, at " + output.Clean(e.Gateway))
			}
		}
		i := slices.IndexFunc(hosts, func(h api.BrowserHost) bool { return h.Id == e.Host })
		if i < 0 {
			return other("is " + output.Clean(e.Host) + " in kelso, which isn't yours: somebody else's personal worker, or one you may not manage")
		}
		o.record = &hosts[i]
		if err := personalHostOwner(o.record, me.Principal); err != nil {
			return err
		}
		switch o.record.Status {
		case api.BrowserHostStatusRemoved:
			o.anew = anewWithdraw
		case api.BrowserHostStatusGone:
			o.anew = anewGone
		}
	} else if i := slices.IndexFunc(hosts, func(h api.BrowserHost) bool {
		return h.Name == o.names.name && h.Status != api.BrowserHostStatusGone
	}); i >= 0 {
		// Its name is taken in kelso by a worker whose key isn't here.
		h := &hosts[i]
		if h.Machine == nil || *h.Machine != o.machine {
			where := "another machine"
			if h.Machine != nil {
				where = "the machine " + *h.Machine
			}
			return clierr.New("worker_name_taken", clierr.ExitOther, "the worker "+o.names.name+" in kelso ("+output.Clean(h.Id)+") is on "+
				output.Clean(where), "set up another with --name")
		}
		o.record, o.anew = h, anewLostKey
		if h.Status == api.BrowserHostStatusRemoved {
			o.anew = anewWithdraw
		}
	}
	if o.record != nil && o.record.Status == api.BrowserHostStatusPaused {
		return workerPaused(o.names.name)
	}
	if o.record != nil && o.anew == anewNot && inv.flag("shared") != (o.record.Scope == api.BrowserHostScopeShared) && inv.res.Set["shared"] {
		return clierr.Usage("--shared: the worker " + o.names.name + " is enrolled as " + string(o.record.Scope) + " already, which setup doesn't change")
	}
	if o.record != nil && o.anew == anewNot {
		o.shared = o.record.Scope == api.BrowserHostScopeShared
	}
	return nil
}

func workerPaused(name string) error {
	return clierr.New("worker_paused", clierr.ExitOther, "the worker "+name+" is paused in kelso", "resume it in kelso before running kelso browser setup again")
}

// An admin may list another person's personal worker, but setup must leave it alone on this Docker too.
func personalHostOwner(h *api.BrowserHost, user string) error {
	if h.Scope != api.BrowserHostScopePersonal || h.Owner != nil && *h.Owner == user {
		return nil
	}
	owner := "an unknown owner"
	if h.Owner != nil {
		owner = output.Clean(*h.Owner)
	}
	return clierr.New("worker_not_yours", clierr.ExitOther,
		"the worker "+output.Clean(h.Name)+" in kelso ("+output.Clean(h.Id)+") is personal to "+owner+"; kelso browser setup leaves it alone",
		"set up another with --name")
}

// current reads the limits of the worker's container, the defaults of a setup that runs again.
func (o *setupOptions) current(ctx context.Context, m machine) (*current, error) {
	out, err := m.docker(ctx, nil, "container", "inspect", "--format", "{{json .Args}} {{.HostConfig.Memory}}", o.names.container)
	if err != nil {
		return nil, err
	}
	argsJSON, mem, _ := strings.Cut(strings.TrimSpace(out), " ")
	var args []string
	if json.Unmarshal([]byte(argsJSON), &args) != nil {
		return nil, fmt.Errorf("the container %s: no arguments", o.names.container)
	}
	c := &current{browsers: 2, memory: 2 << 30, workerMemory: 256 << 20}
	if n, err := strconv.Atoi(value(args, "-slots")); err == nil && n > 0 {
		c.browsers = n
	}
	if n, err := strconv.ParseInt(value(args, "-memory"), 10, 64); err == nil && n > 0 {
		c.memory = n
	}
	if n, err := strconv.ParseInt(mem, 10, 64); err == nil && n > 0 {
		c.workerMemory = n
	}
	if v := value(args, "-private"); v != "" {
		c.private = strings.Split(v, ",")
	}
	return c, nil
}

// value is the word after flag in args.
func value(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

// plan says what setup makes, before it makes anything, one line each.
func (o *setupOptions) plan(gateway string, need, free int64) []string {
	var p []string
	say := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	kind := "your personal worker"
	if o.shared {
		kind = "a shared worker"
	}
	if o.replacePending {
		if o.deferred {
			say("The volume %s records setup for %s; its enrolment can be checked after the worker image is built. Only an unfinished setup is replaced after your yes, with a new key; its helpers are cleared then. Profile volumes stay.", o.names.state, o.previous.description())
		} else {
			say("The volume %s holds an unfinished setup for %s. It is replaced after your yes, with a new key; its helpers are cleared then. Profile volumes stay.", o.names.state, o.previous.description())
		}
	}
	if o.enrolAgain {
		say("It enrols this active worker again with its existing key, memory and profile volumes. It receives a new certificate from this gateway after a passkey step-up.")
	}
	makes := func() {
		say("kelso browser setup makes, on this machine's Docker:")
		say("  - the images %s and %s, built from %s; Docker also keeps its build cache;", o.images.browser, o.images.worker, o.images.source)
		say("  - the volumes %s (the worker's key, certificate and memory) and %s;", o.names.state, o.names.sockets)
		say("  - the container %s, on this machine's own network, which Docker starts again after a restart.", o.names.container)
		say("The worker gets Docker's socket: full power over this machine (root on Linux). A machine or a Docker for this purpose is best.")
	}
	switch {
	case o.anew != anewNot:
		why := map[anew]string{
			anewGone:     "was said in kelso not to come back",
			anewWithdraw: "was withdrawn in kelso",
			anewLostKey:  "is in kelso, but its key isn't on this Docker",
		}[o.anew]
		say("The worker %s (%s) %s. kelso browser setup enrols it anew under its name, with a new key and a new id.", o.names.name, o.record.Id, why)
		if o.anew != anewGone {
			say("First it says in kelso that %s doesn't come back (a passkey step-up): that is final.", o.record.Id)
		}
		makes()
		say("It enrols the worker with %s as %s %s, on the machine %s. The data of its old profiles stays in their volumes.", gateway, kind, o.names.name, o.machine)
	case o.again:
		as := ""
		if o.record != nil {
			as = fmt.Sprintf(", %s in kelso as %s", o.record.Status, o.record.Id)
		}
		say("The worker %s is here already%s. kelso browser setup builds its images again and starts it anew, "+
			"on this machine's own network; its key, its memory and its profiles stay.", o.names.name, as)
		say("Its open browsers end, and with them what agents do in them.")
	case o.enrolled != nil && o.record != nil:
		say("The worker %s is enrolled already, as %s. kelso browser setup builds its images again and starts it.", o.names.name, o.record.Id)
		makes()
	default:
		makes()
		say("It enrols the worker with %s as %s %s, on the machine %s.", gateway, kind, o.names.name, o.machine)
		if o.hasState && !o.replacePending {
			say("The volume %s is here from before, with the worker's key and memory: it goes on as the same worker.", o.names.state)
		}
	}
	was := ""
	if n := o.now; n != nil && (n.browsers != o.browsers || n.memory != o.memory || n.workerMemory != o.workerMemory) {
		was = fmt.Sprintf(" (now %d of %s, and %s for the worker)", n.browsers, size(n.memory), size(n.workerMemory))
	}
	say("Up to %d browsers at once, %s each, and %s for the worker%s take %s with 1 GiB for the machine; %s is free.",
		o.browsers, size(o.memory), size(o.workerMemory), was, size(need), size(free))
	if len(o.private) != 0 {
		say("Its browsers can reach these hosts in your own network, once a profile names them: %s. Whoever drives such a browser, an agent too, reaches them then.", output.Clean(strings.Join(o.private, ", ")))
		if o.shared || o.deferred { // deferred: whether the worker here is shared isn't known yet
			say("On a shared worker every member of the workspace can name them in a profile of their own.")
		}
	} else if o.now != nil && len(o.now.private) != 0 {
		say("Its browsers reach no host in your own network any more (until now: %s).", output.Clean(strings.Join(o.now.private, ", ")))
	}
	say("It opens no port, publishes nothing, and changes none of Docker's settings.")
	return p
}

// step is the arguments of a short container of the worker: a name of its own, the worker's state and small limits.
func (o *setupOptions) step(suffix string, before []string, args ...string) []string {
	a := []string{"run", "--rm", "--pull", "never", "--name", o.names.container + suffix, "--label", browserHostLabel + "=" + o.names.name,
		"--memory", "128m", "--memory-swap", "128m", "--pids-limit", "64", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--mount", "type=volume,src=" + o.names.state + ",dst=" + workerStateDir}
	if suffix == "-ca" || suffix == "-enrol" {
		a = slices.Insert(a, 2, "-i")
	}
	if suffix == "-enrol" {
		a = append(a, "--network", "host") // as the worker: a gateway on this machine is reached too
	}
	if suffix == "-look" {
		for i, arg := range a {
			if arg == "--mount" {
				a[i+1] += ",readonly"
			}
		}
	}
	a = append(a, before...)
	return append(append(a, o.images.worker), args...)
}

// stepUpPatiently is stepUp for a POST that comes after a build of minutes, when the person may be away: once a
// confirmation ran out it asks them whether to go on, and then for a new one. A denied one ends setup.
func (inv *invocation) stepUpPatiently(ctx context.Context, s *session, ask prompter, route string, body any, summary string) (string, error) {
	for {
		hdr, err := inv.stepUp(ctx, s, http.MethodPost, route, nil, body, summary)
		var late confirmationRanOut
		if !errors.As(err, &late) || ask == nil {
			return hdr, err
		}
		if again, aerr := ask.yes("Nobody confirmed in time. Ask for the confirmation again", true); aerr != nil {
			return "", aerr
		} else if !again {
			return "", err
		}
		if err := inv.topLevel(ctx, s, "to enrol the worker"); err != nil { // it may have ended while the question stood
			return "", err
		}
	}
}

// giveUp says in kelso that the worker's old record doesn't come back, so that its name is free again.
func (inv *invocation) giveUp(ctx context.Context, s *session, o setupOptions, ask prompter) error {
	route := "/v1/admin/browser-hosts/" + o.record.Id + "/give-up"
	hdr, err := inv.stepUpPatiently(ctx, s, ask, route, nil,
		fmt.Sprintf("Browser worker %s doesn't come back: it is enrolled anew on %s", o.record.Id, o.machine))
	if err != nil {
		return err
	}
	r, err := s.admin().GiveUpBrowserHostWithResponse(ctx, o.record.Id, &api.GiveUpBrowserHostParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.note("%s doesn't come back, as kelso now says.", o.record.Id)
	return nil
}

var enrolledAs = regexp.MustCompile(`(?m)^enrolled as (brh_[A-Za-z0-9_-]+) in wsp_[A-Za-z0-9_-]+$`)

// unknownCA is what Go says of a certificate from a CA that it doesn't know: then trying for ten minutes changes nothing.
var unknownCA = regexp.MustCompile(`x509: certificate signed by unknown authority|certificate is not trusted`)

// enrolWorker makes a local join token for the worker's key and hands it to the worker without showing it. What the worker
// says meanwhile is shown as it comes.
func (inv *invocation) enrolWorker(ctx context.Context, s *session, m machine, o setupOptions, key string, ask prompter) (string, error) {
	if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
		return "", err
	}
	scope := api.BrowserHostTokenRequestScope("personal")
	if o.shared {
		scope = "shared"
	}
	body := api.CreateBrowserHostTokenJSONRequestBody{Name: o.names.name, Scope: scope, Machine: &o.machine, Key: &key}
	hdr, err := inv.stepUpPatiently(ctx, s, ask, "/v1/admin/browser-hosts/join-tokens", body,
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
	args := []string{"-enrol", "-gateway", tok.GatewayUrl, "-gateway-identity", tok.GatewayIdentity, "-trust-bundle-hash", tok.TrustBundleHash}
	if s.cfg.TLSBindingOnly {
		args = append(args, "-binding-only")
	}
	inv.note("Enrolling the worker; what it says:")
	if err := requireVolume(ctx, m, o.names.state, o.names.name); err != nil {
		return "", err
	}
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	unknown := false
	out, err := m.stream(sctx, strings.NewReader(tok.Token+"\n"), func(line string) {
		if line = workerSaid(line); line == "" {
			return
		}
		inv.note("  %s", line)
		if unknownCA.MatchString(line) && !unknown {
			unknown = true
			stop() // the worker stops and keeps its join, which ends with the token
		}
	}, o.step("-enrol", nil, args...)...)
	switch {
	case unknown:
		return "", clierr.New("gateway_ca_unknown", clierr.ExitOther,
			"the gateway's TLS certificate is from a CA that the worker's container doesn't know",
			"give that CA with --ca-file FILE (PEM), or for a self-signed gateway sign in with `kelso login --tls-binding-only`; "+
				"the token it made expires by itself within ten minutes")
	case err != nil:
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

// workerSaid is a line of the worker for people: the message and error of a log line, the rest as it is.
func workerSaid(line string) string {
	var l struct {
		Msg   string `json:"msg"`
		Error string `json:"error"`
		Err   string `json:"err"`
	}
	if json.Unmarshal([]byte(line), &l) != nil || l.Msg == "" {
		return strings.TrimSpace(line)
	}
	for _, e := range []string{l.Error, l.Err} {
		if e != "" {
			return l.Msg + ": " + e
		}
	}
	return l.Msg
}

// startWorker starts the worker's container and waits until it runs: it tries Chromium's sandbox first, which can take
// a minute. It reports whether the sandbox works.
func (inv *invocation) startWorker(ctx context.Context, m machine, o setupOptions) (bool, error) {
	for _, v := range []string{o.names.state, o.names.sockets} {
		if err := requireVolume(ctx, m, v, o.names.name); err != nil {
			return false, err
		}
	}
	gid, err := m.socketGroup()
	if err != nil {
		return false, fmt.Errorf("docker's socket: %w", err)
	}
	mem := strconv.FormatInt(o.workerMemory, 10)
	// On the machine's network, so that it reaches a gateway on this machine too and knows the machine's addresses,
	// which it refuses to browsers (38 Where the worker runs).
	args := []string{"run", "-d", "--pull", "never", "--name", o.names.container, "--restart", "unless-stopped",
		"--label", browserHostLabel + "=" + o.names.name, "--label", browserSetupLabel + "=" + o.names.state, "--network", "host",
		"--group-add", strconv.FormatUint(uint64(gid), 10), "--mount", "type=bind,src=" + dockerSocket + ",dst=" + dockerSocket,
		"--mount", "type=volume,src=" + o.names.state + ",dst=" + workerStateDir,
		"--mount", "type=volume,src=" + o.names.sockets + ",dst=" + workerSocketsDir,
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", mem, "--memory-swap", mem, "--pids-limit", "256", "--stop-timeout", "60",
		"--log-opt", "max-size=10m", "--log-opt", "max-file=3",
		o.images.worker, "-name", o.names.name, "-image", o.images.browser, "-socket-volume", o.names.sockets,
		"-memory", strconv.FormatInt(o.memory, 10), "-slots", strconv.Itoa(o.browsers)}
	if len(o.private) != 0 {
		args = append(args, "-private", strings.Join(o.private, ","))
	}
	if _, err := m.docker(ctx, nil, args...); err != nil {
		return false, fmt.Errorf("the worker's container: %w", err)
	}
	for end := inv.env.Now().Add(workerStarts); ; {
		logs, _ := m.logs(ctx, o.names.container)
		// Docker calls a container that it starts again and again running: the count of restarts tells.
		state, err := m.docker(ctx, nil, "container", "inspect", "--format", "{{.State.Running}} {{.State.Restarting}} {{.RestartCount}}", o.names.container)
		f := strings.Fields(state)
		up := err == nil && len(f) == 3 && f[0] == "true" && f[1] == "false" && f[2] == "0"
		if sandbox, ok := workerRuns(logs); up && ok {
			return sandbox, nil
		}
		if !up || inv.env.Now().After(end) {
			what := "the worker doesn't start"
			if up {
				what = "the worker doesn't say within three minutes that it runs"
			}
			inv.note("%s; the end of what it said:", what)
			said := strings.Split(strings.TrimRight(logs, "\n"), "\n")
			for _, l := range said[max(0, len(said)-15):] {
				if l = workerSaid(l); l != "" {
					inv.note("  %s", l)
				}
			}
			return false, clierr.New("worker_not_running", clierr.ExitOther, what,
				"see `docker logs "+o.names.container+"`; kelso browser setup repairs it when run again")
		}
		if err := inv.env.Sleep(ctx, time.Second); err != nil {
			return false, err
		}
	}
}

func (inv *invocation) waitForWorker(ctx context.Context, s *session, m machine, n workerNames, host string, before int64) error {
	inv.note("The process runs; waiting for the gateway to accept this start.")
	poll, cancel := context.WithTimeout(ctx, workerStarts)
	defer cancel()
	for end := inv.env.Now().Add(workerStarts); ; {
		r, err := s.admin().GetBrowserHostWithResponse(poll, host)
		if err = check(r, err, http.StatusOK); err == nil && r.JSON200.LastConnection > before && r.JSON200.Status == api.BrowserHostStatusActive {
			return nil
		}
		if err == nil && r.JSON200.Status == api.BrowserHostStatusPaused {
			return workerPaused(n.name)
		}
		if err != nil || inv.env.Now().After(end) {
			logCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			logs, _ := m.logs(logCtx, n.container)
			cancel()
			inv.note("The gateway hasn't accepted this worker since this start; its last messages:")
			lines := strings.Split(strings.TrimRight(logs, "\n"), "\n")
			for _, line := range lines[max(0, len(lines)-15):] {
				if line = workerSaid(line); line != "" {
					inv.note("  %s", line)
				}
			}
			if err != nil {
				inv.note("The gateway's connection report couldn't be read: %s", err)
			}
			return clierr.New("worker_not_connected", clierr.ExitOther, "the process started, but the gateway hasn't confirmed a connection from this start (at most three minutes)",
				"check the worker's gateway address, network and CA with `docker logs "+n.container+"`; if paused, resume it in kelso; after a replaced worker CA, run `kelso browser setup --name "+n.name+" --enrol-again` to enrol again with its key, memory and profiles kept")
		}
		if err := inv.env.Sleep(poll, time.Second); err != nil && ctx.Err() != nil {
			return ctx.Err()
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

// setupWorkers are the names of the workers that setup made on this Docker: by their containers, and by their volumes,
// which stay after a remove that keeps them.
func setupWorkers(ctx context.Context, m machine) ([]string, error) {
	out, err := m.docker(ctx, nil, "ps", "-a", "--filter", "label="+browserSetupLabel, "--format", `{{.Label "`+browserHostLabel+`"}}`)
	if err != nil {
		return nil, err
	}
	names := strings.Fields(out)
	vols, err := m.docker(ctx, nil, "volume", "ls", "--filter", "label="+browserHostLabel, "--format", `{{.Name}}	{{.Label "`+browserHostLabel+`"}}`)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(vols) {
		v, name, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if n := namesOf(name); checkWorkerName(name) == nil && (v == n.state || strings.HasPrefix(v, n.profilePrefix())) {
			names = append(names, name)
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(names))), nil
}

func runBrowserRemove(ctx context.Context, inv *invocation) error {
	m := inv.machine()
	if err := sameDocker(ctx, inv, m); err != nil {
		return err
	}
	name := inv.str("name")
	if name == "" {
		names, err := setupWorkers(ctx, m)
		if err != nil {
			return err
		}
		switch len(names) {
		case 0:
			return clierr.New("no_worker", clierr.ExitOther, "kelso browser setup made no worker on this Docker", "")
		case 1:
			name = names[0]
		default:
			return clierr.Usage("there are several workers here (" + strings.Join(names, ", ") + "); say which with --name")
		}
	}
	if err := checkWorkerName(name); err != nil {
		return clierr.Usage("--name: " + err.Error())
	}
	n := namesOf(name)
	stateLabels, stateExists, err := volumeLabels(ctx, m, n.state, name)
	if err != nil {
		return err
	}
	if _, _, err := volumeLabels(ctx, m, n.sockets, name); err != nil {
		return err
	}
	vols, err := m.docker(ctx, nil, "volume", "ls", "--quiet", "--filter", "label="+browserHostLabel+"="+name)
	if err != nil {
		return err
	}
	var profiles []string
	hasState := stateExists
	for v := range strings.Lines(vols) {
		v = strings.TrimSpace(v)
		if p, ok := strings.CutPrefix(v, n.profilePrefix()); ok {
			profiles = append(profiles, p)
		}
		hasState = hasState || v == n.state
	}
	slices.Sort(profiles) // Docker promises no order, and a person compares the list with the one in kelso
	label, err := m.docker(ctx, nil, "container", "inspect", "--format", `{{index .Config.Labels "`+browserSetupLabel+`"}}`, n.container)
	hasContainer := err == nil
	switch {
	case hasContainer && strings.TrimSpace(label) != n.state:
		return clierr.New("not_setups_worker", clierr.ExitOther, "the container "+n.container+" isn't one that kelso browser setup made", "")
	case !hasContainer && !hasState && len(profiles) == 0:
		return clierr.New("no_worker", clierr.ExitOther, "there is no worker "+name+" on this Docker", "")
	}
	del := inv.flag("delete_profiles")
	ask := inv.prompterFor(ctx, inv.flag("yes"))
	if ask == nil && !inv.flag("yes") && !del {
		return clierr.Usage("kelso browser remove asks before it changes anything: run it in a terminal, or add --yes")
	}
	gone := "It stays listed in kelso, and its name stays taken there, until somebody says that it doesn't come back."
	inv.note("kelso browser remove stops the worker %s (its browsers end first) and removes its container.", name)
	if gateway := stateLabels[setupGatewayLabel]; gateway != "" {
		inv.note("The state volume records gateway %s, workspace %s, user %s. Remove is local maintenance and doesn't check who is signed in there.", gateway, stateLabels[setupWorkspaceLabel], stateLabels[setupUserLabel])
	}
	switch {
	case del && len(profiles) != 0:
		inv.note("It deletes the data of its %d profile(s), with their sign-ins: %s. Then the worker's key and memory.",
			len(profiles), strings.Join(profiles, ", "))
		inv.note("%s", gone)
	case del:
		inv.note("It deletes the worker's key and memory. %s", gone)
	case len(profiles) == 0:
		inv.note("It holds no profile here. Its key and memory stay in %s, so that kelso browser setup brings it back, unless you delete them.", n.state)
	default:
		inv.note("Its %d profile(s) stay, with their sign-ins and the worker's key, so that kelso browser setup brings them back, "+
			"unless you delete them: %s.", len(profiles), strings.Join(profiles, ", "))
	}
	if ask != nil {
		if del {
			// What is deleted can't come back: no is the default.
			if ok, err := ask.yes("Remove the worker "+name+" and delete this", false); err != nil {
				return err
			} else if !ok {
				return errCancelled
			}
		} else {
			if ok, err := ask.yes("Remove the worker "+name, true); err != nil {
				return err
			} else if !ok {
				return errCancelled
			}
			what := "Also delete its key and memory"
			if len(profiles) != 0 {
				what = fmt.Sprintf("Also delete the data of its %d profile(s), their sign-ins, and the worker's key and memory", len(profiles))
			}
			if del, err = ask.yes(what, false); err != nil {
				return err
			}
			if del {
				inv.note("%s", gone)
			}
		}
	}
	if hasContainer {
		if _, err := m.docker(ctx, nil, "stop", "--time", "60", n.container); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "rm", n.container); err != nil {
			return err
		}
	}
	// What the worker's sessions left behind, if a browser outlived it; never a volume, which may be a profile.
	label = "label=" + browserHostLabel + "=" + name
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
	// The profiles first and the key last: a remove that stops half-way leaves what finds the rest again.
	var remove []string
	if del {
		for _, p := range profiles {
			remove = append(remove, n.profilePrefix()+p)
		}
	}
	remove = append(remove, n.sockets)
	var stayed []string
	for _, v := range remove {
		if _, exists, err := volumeLabels(ctx, m, v, name); err != nil {
			return err
		} else if !exists {
			continue
		}
		if _, err := m.docker(ctx, nil, "volume", "rm", v); err != nil {
			inv.note("%s stays: %v", v, err)
			stayed = append(stayed, v)
		}
	}
	if del && len(stayed) == 0 && hasState {
		if err := requireVolume(ctx, m, n.state, name); err != nil {
			return err
		}
		if _, err := m.docker(ctx, nil, "volume", "rm", n.state); err != nil {
			inv.note("%s stays: %v", n.state, err)
			stayed = append(stayed, n.state)
		}
	}
	if len(stayed) != 0 {
		what := "run kelso browser remove --name " + name + " again once nothing uses them"
		if del {
			what = "run kelso browser remove --name " + name + " --delete-profiles again once nothing uses them; the worker's key stays until its profiles are gone"
		}
		return clierr.New("volumes_in_use", clierr.ExitOther, "these volumes stay: "+strings.Join(stayed, ", "), what)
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
