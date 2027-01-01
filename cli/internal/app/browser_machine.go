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
	"syscall"
)

// machine is what `kelso browser` needs of the machine it runs on: Docker, the group of Docker's socket, its free
// memory and its name. Tests give another (Env.machine).
type machine interface {
	// docker runs the docker command with args and stdin (nil: none) and returns its standard output. A failure carries
	// the end of what it wrote to standard error.
	docker(ctx context.Context, stdin io.Reader, args ...string) (string, error)
	// socketGroup is the group of Docker's socket, which the worker's container joins to reach it.
	socketGroup() (uint32, error)
	// freeMemory is the memory the machine has available, when it can tell.
	freeMemory() (int64, bool)
	hostname() (string, error)
}

// dockerSocket is the socket that the worker gets mounted: only Docker's default one, as the worker's container reaches
// the same Docker through it that setup talks to.
const dockerSocket = "/var/run/docker.sock"

// realMachine is the machine this process runs on.
type realMachine struct{}

func (realMachine) docker(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	var out, said bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: arguments that setup builds, without a shell
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &said
	if err := cmd.Run(); err != nil {
		return out.String(), &dockerError{args: args, err: err, said: strings.TrimSpace(tail(said.String(), 2000))}
	}
	return out.String(), nil
}

func (realMachine) socketGroup() (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(dockerSocket, &st); err != nil {
		return 0, err
	}
	return st.Gid, nil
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
