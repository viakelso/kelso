package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// machine is what `kelso browser` needs of the machine it runs on: Docker, the group of Docker's socket, its free
// memory and its name. Tests give another (Env.machine).
type machine interface {
	// docker runs the docker command with args and stdin (nil: none) and returns its standard output. A failure carries
	// the end of what it wrote to standard error.
	docker(ctx context.Context, stdin io.Reader, args ...string) (string, error)
	// stream is docker, and hands each line of both outputs to said as it comes.
	stream(ctx context.Context, stdin io.Reader, said func(line string), args ...string) (string, error)
	// logs is what a container wrote, on both outputs: the worker logs to standard error.
	logs(ctx context.Context, container string) (string, error)
	// socketGroup is the group of Docker's socket, which the worker's container joins to reach it.
	socketGroup() (uint32, error)
	// freeMemory is the memory the machine has available, when it can tell.
	freeMemory() (int64, bool)
	hostname() (string, error)
}

// dockerSocket is the socket that the worker gets mounted: only Docker's default one, as the worker's container reaches
// the same Docker through it that setup talks to.
const dockerSocket = "/var/run/docker.sock"

// realMachine is the machine this process runs on. socket is Docker's socket, dockerSocket but in tests.
type realMachine struct{ socket string }

// dockerCommand is docker with args. A stop of setup stops it as Ctrl-C would, so that a docker run stops its container
// too: killed at once, it would leave the container running.
func dockerCommand(ctx context.Context, stdin io.Reader, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: arguments that setup builds, without a shell
	cmd.Stdin = stdin
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 70 * time.Second // the worker's own stop timeout, and a little
	return cmd
}

func (realMachine) docker(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	var out, said bytes.Buffer
	cmd := dockerCommand(ctx, stdin, args)
	cmd.Stdout, cmd.Stderr = &out, &said
	if err := cmd.Run(); err != nil {
		return out.String(), &dockerError{args: args, err: err, said: strings.TrimSpace(tail(said.String(), 2000))}
	}
	return out.String(), nil
}

func (realMachine) stream(ctx context.Context, stdin io.Reader, said func(string), args ...string) (string, error) {
	var out, both lines
	both.said = said
	cmd := dockerCommand(ctx, stdin, args)
	cmd.Stdout, cmd.Stderr = io.MultiWriter(&out, &both), &both
	err := cmd.Run()
	both.flush()
	if err != nil {
		return out.String(), &dockerError{args: args, err: err, said: strings.TrimSpace(tail(both.String(), 2000))}
	}
	return out.String(), nil
}

func (realMachine) logs(ctx context.Context, container string) (string, error) {
	var both bytes.Buffer
	cmd := dockerCommand(ctx, nil, []string{"logs", container})
	cmd.Stdout, cmd.Stderr = &both, &both
	if err := cmd.Run(); err != nil {
		return both.String(), &dockerError{args: []string{"logs"}, err: err, said: strings.TrimSpace(tail(both.String(), 2000))}
	}
	return both.String(), nil
}

// lines keeps what is written, and hands each whole line to said. Both outputs write to it, one at a time.
type lines struct {
	mu   sync.Mutex
	all  bytes.Buffer
	part []byte
	said func(string)
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all.Write(p)
	if l.said == nil {
		return len(p), nil
	}
	l.part = append(l.part, p...)
	for {
		i := bytes.IndexByte(l.part, '\n')
		if i < 0 {
			break
		}
		l.said(string(l.part[:i]))
		l.part = l.part[i+1:]
	}
	return len(p), nil
}

func (l *lines) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.part) != 0 && l.said != nil {
		l.said(string(l.part))
	}
	l.part = nil
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all.String()
}

func (realMachine) freeMemory() (int64, bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "MemAvailable:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			return kb << 10, err == nil
		}
	}
	return 0, false
}

func (realMachine) hostname() (string, error) { return os.Hostname() }

// dockerError is a docker command that failed.
type dockerError struct {
	args []string
	err  error
	said string
}

func (e *dockerError) Error() string {
	what := "docker " + e.args[0]
	if e.said != "" {
		return fmt.Sprintf("%s: %v: %s", what, e.err, e.said)
	}
	return fmt.Sprintf("%s: %v", what, e.err)
}

func (e *dockerError) Unwrap() error { return e.err }

// exitCode is the exit code of a docker command that ran and failed, -1 for any other error.
func exitCode(err error) int {
	var e interface{ ExitCode() int } // *exec.ExitError, and the failures of a test's machine
	if errors.As(err, &e) {
		return e.ExitCode()
	}
	return -1
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// machine is the machine of this run.
func (inv *invocation) machine() machine {
	if inv.env.machine != nil {
		return inv.env.machine
	}
	return realMachine{}
}
