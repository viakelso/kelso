package stack

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Proc is a running process with its combined output.
type Proc struct {
	Name string
	Cmd  *exec.Cmd
	Out  *SyncBuffer
	Done chan struct{} // closed when the process exited; Err is set then
	Err  error
}

// DefaultOutputCap is how much of a process's output a SyncBuffer keeps: the most recent bytes.
const DefaultOutputCap = 8 << 20

// markers are what Raced and Leaked look for; a SyncBuffer notes them as output arrives, so they are found even
// after the text has been dropped from the bounded buffer.
var markers = []string{raceMarker, canary.Marker}

const raceMarker = "WARNING: DATA RACE"

// SyncBuffer keeps a process's most recent output (Cap bytes, DefaultOutputCap when 0), safe for concurrent writes
// and reads. A long-running stack would otherwise hold every log line for its whole life. It notes the race and
// canary markers as they arrive, also one split across writes.
type SyncBuffer struct {
	Cap int

	mu      sync.Mutex
	b       []byte
	dropped bool
	carry   []byte // the end of the previous write, for a marker split across writes
	seen    map[string]bool
}

func (s *SyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scan := append(s.carry, p...)
	for _, m := range markers {
		if bytes.Contains(scan, []byte(m)) {
			if s.seen == nil {
				s.seen = map[string]bool{}
			}
			s.seen[m] = true
		}
	}
	const keep = 64 // longer than any marker
	if len(scan) > keep {
		scan = scan[len(scan)-keep:]
	}
	s.carry = append(s.carry[:0], scan...)
	limit := s.Cap
	if limit <= 0 {
		limit = DefaultOutputCap
	}
	s.b = append(s.b, p...)
	if len(s.b) > limit {
		// Drop the oldest half-cap at once, so trimming costs little per write.
		cut := len(s.b) - limit/2
		s.b = append(s.b[:0], s.b[cut:]...)
		s.dropped = true
	}
	return len(p), nil
}

// String returns the output kept, starting with "…" when older output was dropped.
func (s *SyncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropped {
		return "…" + string(s.b)
	}
	return string(s.b)
}

// saw reports whether marker (a race report's or the canary's) ever appeared in the output.
func (s *SyncBuffer) saw(marker string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[marker]
}

// StartProc starts a long-running process. Echo, when set, also receives its output (kelso-dev prints it).
func StartProc(name string, env []string, stdin io.Reader, echo io.Writer, bin string, args ...string) (*Proc, error) {
	// The process outlives any request context: Stop ends it.
	cmd := exec.CommandContext(context.Background(), bin, args...) //nolint:gosec // G204: binaries the caller built
	cmd.Env = env
	cmd.Stdin = stdin
	p := &Proc{Name: name, Cmd: cmd, Out: &SyncBuffer{}, Done: make(chan struct{})}
	var out io.Writer = p.Out
	if echo != nil {
		out = io.MultiWriter(p.Out, &prefixWriter{w: echo, prefix: name + ": "})
	}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	go func() { p.Err = cmd.Wait(); close(p.Done) }()
	return p, nil
}

// Stop ends the process with SIGTERM (SIGKILL after grace) and waits for it.
func (p *Proc) Stop(grace time.Duration) {
	select {
	case <-p.Done:
		return
	default:
	}
	_ = p.Cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.Done:
	case <-time.After(grace):
		_ = p.Cmd.Process.Kill()
		<-p.Done
	}
}

// Raced reports whether the process printed a data race report.
func (p *Proc) Raced() bool { return p.Out.saw(raceMarker) }

// Leaked reports whether the process printed a canary secret: no log line or error may carry one.
func (p *Proc) Leaked() bool { return p.Out.saw(canary.Marker) }

// WaitOutput waits until the process printed text matching re and returns the last submatch (or the match).
func (p *Proc) WaitOutput(re *regexp.Regexp, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		if m := re.FindStringSubmatch(p.Out.String()); m != nil {
			return m[len(m)-1], nil
		}
		select {
		case <-p.Done:
			// The process may have printed the text and exited since the check above; Wait has copied all its
			// output by the time Done is closed, so look once more before calling it an early exit.
			if m := re.FindStringSubmatch(p.Out.String()); m != nil {
				return m[len(m)-1], nil
			}
			return "", fmt.Errorf("%s exited (%w) before printing %s:\n%s", p.Name, p.Err, re, Tail(p.Out.String(), 4000))
		default:
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("%s didn't print %s:\n%s", p.Name, re, Tail(p.Out.String(), 4000))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Result is a finished short command.
type Result struct {
	Stdout, Stderr string
	Err            error
}

// Run runs a short command to completion (two minutes at most).
func Run(ctx context.Context, env []string, stdin string, bin string, args ...string) Result {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: binaries the caller built
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return Result{Stdout: out.String(), Stderr: errb.String(), Err: err}
}

// Tail returns the last n bytes of s.
func Tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// WaitFor polls cond every 100 ms until it holds or the timeout passes.
func WaitFor(what string, timeout time.Duration, cond func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := cond()
		if err != nil {
			return fmt.Errorf("waiting for %s: %w", what, err)
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// prefixWriter prefixes every line written to w.
type prefixWriter struct {
	mu     sync.Mutex
	w      io.Writer
	prefix string
	mid    bool
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out bytes.Buffer
	for _, c := range b {
		if !p.mid {
			out.WriteString(p.prefix)
			p.mid = true
		}
		out.WriteByte(c)
		if c == '\n' {
			p.mid = false
		}
	}
	if _, err := p.w.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}
