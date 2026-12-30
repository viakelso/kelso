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
)

const (
	hostLabel    = "com.viakelso.browser.host"
	sessionLabel = "com.viakelso.browser.session"

	browserUser = "10001"       // browser/image/Dockerfile
	proxyUser   = "65534:65534" // nobody
	proxyPort   = "3128"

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
	// Memory is the limit of one browser, in bytes.
	Memory int64
	// View is where viewers connect for the picture. Whoever accepts them there passes them on to the Picture door.
	View netip.AddrPort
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
	cfg     Config
	sandbox bool

	mu   sync.Mutex
	busy map[string]bool // profiles
}

var _ backend.Backend = (*Backend)(nil)

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	profileRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Open removes what an earlier run left behind, except profiles, and finds out whether Chromium's sandbox works here.
func Open(ctx context.Context, cfg Config) (*Backend, error) {
	if !nameRE.MatchString(cfg.Name) || cfg.Image == "" || !filepath.IsAbs(cfg.Dir) || cfg.Memory <= 0 || !cfg.View.IsValid() || cfg.View.Port() == 0 {
		return nil, errors.New("containers: needs a name, an image, an absolute directory, a memory limit and an address for viewers")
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
	args := append([]string{"run", "--rm", "--label", sessionLabel + "=probe", "--network", "none", "--user", browserUser + ":" + browserUser}, b.limits(100<<20, proxyProcesses)...)
	// What Chromium's sandbox needs: namespaces of its own and chroot in them, without any right outside. Docker's default
	// seccomp filter refuses both.
	out, err := docker(ctx, append(args, cfg.Image, "sh", "-c", "unshare --user --map-root-user --pid --net --fork chroot / true 2>/dev/null && echo yes || echo no")...)
	if err != nil {
		return nil, err
	}
	b.sandbox = out == "yes"
	return b, nil
}

// Sandbox reports whether Chromium's own sandbox is on. If not, the container is the only wall.
func (b *Backend) Sandbox() bool { return b.sandbox }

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
