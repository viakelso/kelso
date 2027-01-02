// Package containers runs browsers in containers on Linux (38 The container). A session is two of them: the browser, in a
// network that leads nowhere, and its egress proxy, which is in that network and in one with a way out.
//
// It drives the docker command, because `docker run -i` is all the leases need: the input of the container is a pipe of
// this process, so it ends with it. Everything it creates has a label with Config.Name, and it touches nothing else.
package containers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/transfer"
)

const (
	hostLabel    = "com.viakelso.browser.host"
	sessionLabel = "com.viakelso.browser.session"
	// characterLabel is "yes" on an image whose screen takes a key for any character (browser/image/neko-keys.patch).
	characterLabel = "com.viakelso.browser.any-character"

	browserUser = "10001"       // browser/image/Dockerfile
	proxyUser   = "65534:65534" // nobody
	proxyPort   = "3128"

	// transferSize is the size of the transfer folder. It is in memory, which the container gets on top of the browser's: so
	// the folder is never on the disk, whatever ends the session.
	transferSize = 512 << 20

	browserProcesses = 1000 // threads count too
	proxyProcesses   = 64
	// The kernel's buffers count towards the container too, and by default one connection's grow to many megabytes, so a
	// few downloads that the browser reads slowly could end the session. With 512 connections (package egress), each full
	// on the way in and out again, these are 256 MiB. The proxy's own buffers are 32 MiB.
	proxyMemory    = 512 << 20
	proxySocketMax = 256 << 10
)

// Config is the browser host's own configuration.
type Config struct {
	// Name tells the containers of this host from those of another one on the same machine.
	Name  string
	Image string
	// Dir is where the sockets are. Short: a socket's path has at most 107 bytes.
	Dir string
	// SocketVolume is the Docker volume that is mounted at Dir, when this process runs in a container itself. Docker looks
	// for the source of a bind mount on its own machine, where Dir isn't, so the sessions then get their part of the volume
	// by its sub-path. Empty: Dir is a folder of the machine that runs Docker.
	SocketVolume string
	// WriteTime is how long a browser that is stopped gets to write its profile. Zero: 5 seconds.
	WriteTime time.Duration
	// Memory is the limit of one browser, in bytes. Its transfer folder has 512 MB of its own.
	Memory int64
	// View is where viewers connect for the picture. Whoever accepts them there passes them on to the Picture door.
	View netip.AddrPort
	// RequireSandbox makes Open fail with backend.ErrNoSandbox where Chromium's own sandbox doesn't work.
	RequireSandbox bool
	// Private hosts may have a private address (38 The way out).
	Private []string
	// Forbidden are addresses of this machine that it doesn't know itself, such as a public one in front of it.
	Forbidden []netip.Prefix
	// Log gets what the containers write, for looking into a fault. It can name what a browser visits. Nil drops it.
	// Several write to it at the same time.
	Log io.Writer

	proxyArgs []string // more arguments for the proxy's container, for tests
}

// Backend implements backend.Backend.
type Backend struct {
	cfg          Config
	sandbox      bool
	anyCharacter bool

	mu   sync.Mutex
	busy map[string]bool // profiles
}

var _ backend.Backend = (*Backend)(nil)

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	profileRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	volumeRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`) // what Docker takes, without a comma for --mount
)

// Open removes what an earlier run left behind, except profiles, and finds out whether Chromium's sandbox works here.
func Open(ctx context.Context, cfg Config) (*Backend, error) {
	if !nameRE.MatchString(cfg.Name) || cfg.Image == "" || !filepath.IsAbs(cfg.Dir) || cfg.Memory <= 0 || !cfg.View.IsValid() || cfg.View.Port() == 0 {
		return nil, errors.New("containers: needs a name, an image, an absolute directory, a memory limit and an address for viewers")
	}
	if cfg.SocketVolume != "" && !volumeRE.MatchString(cfg.SocketVolume) {
		return nil, errors.New("containers: not the name of a volume")
	}
	version, err := docker(ctx, "version", "-f", "{{.Server.Version}}")
	if err != nil {
		return nil, err
	}
	// Older versions have no isolated networks: a browser could reach the machine in them.
	if major, _, _ := strings.Cut(version, "."); atoi(major) < 28 {
		return nil, fmt.Errorf("containers: needs Docker 28 or later, not %q", version)
	}
	b := &Backend{cfg: cfg, busy: map[string]bool{}}
	if err := b.remove(ctx, sessionLabel); err != nil {
		return nil, err
	}
	if err := os.RemoveAll(b.sockets()); err != nil {
		return nil, err
	}
	// The network with the way out stays from run to run: it holds nothing of a session.
	if out, err := docker(ctx, "network", "ls", "-q", "--filter", "name=^"+b.outside()+"$"); err != nil {
		return nil, err
	} else if out == "" {
		if _, err := docker(ctx, "network", "create", "--label", hostLabel+"="+cfg.Name, b.outside()); err != nil {
			return nil, err
		}
	}
	if err := b.trySandbox(ctx); err != nil {
		return nil, err
	}
	// Asked of the image and not taken for granted: letters would be lost in an older one, and nobody would hear of it.
	label, err := docker(ctx, "image", "inspect", "-f", `{{index .Config.Labels "`+characterLabel+`"}}`, cfg.Image)
	if err != nil {
		return nil, err
	}
	b.anyCharacter = label == "yes"
	if cfg.RequireSandbox && !b.sandbox {
		return nil, backend.ErrNoSandbox
	}
	return b, nil
}

// trySandbox starts Chromium with its sandbox and, if that fails, without. Only Chromium knows what it needs, and the
// kernel, AppArmor and the way Docker runs all have a say in it. If it starts without, it gets a second try with it: the
// first start after a boot can take too long only because nothing is in memory yet.
func (b *Backend) trySandbox(ctx context.Context) error {
	profile, err := seccompProfile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.sockets(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(b.seccomp(), profile, 0o600); err != nil {
		return err
	}
	const try = `said=$(mktemp)
try() { HOME=$(mktemp -d) timeout 30 chromium "$@" --headless --disable-gpu --no-first-run --dump-dom about:blank 2>"$said" | grep -q "<html"; }
if try; then echo yes
elif try --no-sandbox; then if try; then echo yes; else echo no; tail -c 4000 "$said"; fi
else echo neither; tail -c 4000 "$said"; fi`
	args := append([]string{"run", "--rm", "--label", sessionLabel + "=probe", "--network", "none", "--user", browserUser + ":" + browserUser},
		b.browserLimits(true)...)
	out, err := docker(ctx, append(args, b.cfg.Image, "bash", "-c", try)...)
	if err != nil {
		return err
	}
	works, said, _ := strings.Cut(out, "\n")
	if works != "yes" && b.cfg.Log != nil {
		_, _ = fmt.Fprintf(b.cfg.Log, "a trial start of Chromium failed: %s\n", said)
	}
	switch works {
	case "yes":
		b.sandbox = true
	case "no":
	default: // not a reason to go on without the sandbox
		return errors.New("containers: Chromium starts neither with its sandbox nor without: " + last([]byte(said)))
	}
	return nil
}

// Sandbox implements backend.Backend.
func (b *Backend) Sandbox() bool { return b.sandbox }

// AnyCharacter implements backend.Backend.
func (b *Backend) AnyCharacter() bool { return b.anyCharacter }

// writeTime is Config.WriteTime or its default. Chromium keeps new cookies in memory for up to half a minute, so a sign-in
// just before the end would be lost without it.
func (b *Backend) writeTime() time.Duration {
	if b.cfg.WriteTime > 0 {
		return b.cfg.WriteTime
	}
	return 5 * time.Second
}

func (b *Backend) seccomp() string { return filepath.Join(b.sockets(), "seccomp.json") }
func (b *Backend) sockets() string { return filepath.Join(b.cfg.Dir, b.cfg.Name) }
func (b *Backend) outside() string { return "kelso-browser-" + b.cfg.Name + "-out" }
func (b *Backend) volume(profile string) string {
	return "kelso-browser-" + b.cfg.Name + "-profile-" + profile
}

// limits are the arguments that every container of this package has.
func (b *Backend) limits(memory int64, processes int) []string {
	bytes := strconv.FormatInt(memory, 10)
	return []string{
		"--label", hostLabel + "=" + b.cfg.Name, "--pull", "never", "--log-driver", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", strconv.Itoa(processes),
		"--memory", bytes, "--memory-swap", bytes, "--cpus", strconv.Itoa(min(2, runtime.NumCPU())),
	}
}

// browserLimits are the arguments of a container for Chromium. It gets the wider seccomp profile only if its sandbox uses
// it: otherwise that would only open more of the kernel to whoever breaks in.
func (b *Backend) browserLimits(sandbox bool) []string {
	args := append(b.limits(b.cfg.Memory+transferSize, browserProcesses),
		"--shm-size", "1g", "--tmpfs", "/tmp:mode=1777,nosuid,nodev", // both count as memory of the container
		"--tmpfs", "/home/browser:uid="+browserUser+",gid="+browserUser+",mode=0700,nosuid,nodev",
		"--tmpfs", fmt.Sprintf("%s:uid=%s,gid=%s,mode=0700,nosuid,nodev,noexec,size=%d,nr_inodes=4096", transfer.Dir, browserUser, browserUser, transferSize))
	if sandbox {
		args = append(args, "--security-opt", "seccomp="+b.seccomp())
	}
	return args
}

// take marks a profile as busy.
func (b *Backend) take(profile string) error {
	if !profileRE.MatchString(profile) {
		return errors.New("containers: not the id of a profile")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busy[profile] {
		return backend.ErrBusy
	}
	b.busy[profile] = true
	return nil
}

func (b *Backend) free(profile string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.busy, profile)
}

// DeleteProfile implements backend.Backend.
func (b *Backend) DeleteProfile(ctx context.Context, profile string) error {
	if err := b.take(profile); err != nil {
		return err
	}
	defer b.free(profile)
	_, err := docker(ctx, "volume", "rm", "-f", b.volume(profile)) // fails while a container has it
	return err
}

// DeleteAll implements backend.Backend. It also removes what sessions left when their removal failed: containers,
// networks and folders.
func (b *Backend) DeleteAll(ctx context.Context) ([]string, error) {
	b.mu.Lock()
	busy := len(b.busy) > 0
	b.mu.Unlock()
	if busy {
		return nil, backend.ErrBusy
	}
	if err := b.remove(ctx, sessionLabel); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(b.sockets())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := os.RemoveAll(filepath.Join(b.sockets(), e.Name())); err != nil {
				return nil, err
			}
		}
	}
	var deleted []string
	for range 2 { // the second list shows that none is left
		out, err := docker(ctx, "volume", "ls", "-q", "--filter", "label="+hostLabel+"="+b.cfg.Name)
		if err != nil {
			return deleted, err
		}
		var left []string
		for _, v := range strings.Fields(out) {
			if profile, ok := strings.CutPrefix(v, b.volume("")); ok {
				left = append(left, profile)
			}
		}
		if len(left) == 0 {
			return deleted, nil
		}
		for _, profile := range left {
			if err := b.DeleteProfile(ctx, profile); err != nil {
				return deleted, err
			}
			deleted = append(deleted, profile)
		}
	}
	return deleted, errors.New("containers: volumes of profiles are still there")
}

// remove removes this host's containers and networks with a label, and returns nil only when Docker says that none is
// left.
func (b *Backend) remove(ctx context.Context, label string) error {
	for _, kind := range []struct{ list, remove []string }{
		{[]string{"ps", "-aq"}, []string{"rm", "-f"}},
		{[]string{"network", "ls", "-q"}, []string{"network", "rm"}},
	} {
		for {
			out, err := docker(ctx, append(kind.list, "--filter", "label="+hostLabel+"="+b.cfg.Name, "--filter", "label="+label)...)
			if err != nil {
				return err
			}
			if out == "" {
				break
			}
			// Its error doesn't count: a container that goes by itself at this moment is one. The list decides.
			_, last := docker(ctx, append(kind.remove, strings.Fields(out)...)...)
			select {
			case <-ctx.Done():
				return errors.Join(ctx.Err(), last)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}

// forbidden are the addresses of this machine and the networks of its containers.
func (b *Backend) forbidden(ctx context.Context) ([]netip.Prefix, error) {
	out := append([]netip.Prefix{}, b.cfg.Forbidden...)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
	}
	ids, err := docker(ctx, "network", "ls", "-q")
	if err != nil {
		return nil, err
	}
	for _, id := range strings.Fields(ids) {
		subnets, err := docker(ctx, "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", id)
		if err != nil {
			continue // removed since the list was made
		}
		for _, s := range strings.Fields(subnets) {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// docker runs a docker command and returns what it prints.
func docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // the arguments are this package's, ids are checked
	var out, fault bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &fault
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("containers: docker %s: %w: %s", args[0], errors.Join(err, ctx.Err()), last(fault.Bytes()))
	}
	return strings.TrimSpace(out.String()), nil
}

// last is the end of what a command wrote.
func last(b []byte) string { return strings.TrimSpace(string(b[max(0, len(b)-500):])) }

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }
