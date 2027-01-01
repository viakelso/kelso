package app

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// brokenBuild is a Docker whose builds fail.
type brokenBuild struct {
	*fakeMachine
	said string
}

func (m brokenBuild) docker(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	if args[0] == "buildx" && args[1] == "build" {
		return "", &dockerError{args: args, err: exitErr(1), said: m.said}
	}
	return m.fakeMachine.docker(ctx, stdin, args...)
}

// A failed build names the image, a reason and what to do, and never what Docker said: that can hold the machine's paths
// and a proxy's password.
func TestBrowserSetupSaysWhyABuildFailed(t *testing.T) {
	onLinuxHere(t)
	const private = "http://me:hunter2@proxy.corp:3128 /home/someone/secret-project/Dockerfile"
	for said, want := range map[string]string{
		"ERROR: failed to build: failed to receive status: rpc error: code = Unavailable desc = error reading from server: EOF": "Docker's builder ended or lost its connection",
		"------\n > [browser 3/9] RUN apt-get update:\n" + private + "\nE: Failed to fetch\n------":                             "a download failed (step browser 3/9, docker's exit code 1)",
		"write " + private + ": no space left on device":                                                                        "the disk that Docker uses is full",
		"process \"/bin/sh -c go build\" did not complete successfully: exit code: 137":                                         "ran out of memory",
		"something new about " + private: "the image kelso-browser wasn't built (docker's exit code 1)",
	} {
		h, m, src := setupHarness(t)
		h.machine = brokenBuild{m, said}
		r := h.run("browser", "setup", "--source", src, "--yes")
		if r.code == 0 || !strings.Contains(r.err, want) || !strings.Contains(r.err, "docker buildx build --builder default --target browser") {
			t.Errorf("%q: %d %s", said, r.code, r.err)
		}
		_, failure, _ := strings.Cut(r.err, "wasn't built")
		for _, s := range []string{"hunter2", "someone", "secret-project", src} {
			if strings.Contains(r.err, "secret-project") || strings.Contains(failure, s) {
				t.Errorf("%q: shows %s: %s", said, s, r.err)
			}
		}
	}
}

// A log gets a line when an image starts and one when it is done, however long it takes.
func TestBrowserSetupNamesEachImage(t *testing.T) {
	onLinuxHere(t)
	h, _, src := setupHarness(t)
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	for _, line := range []string{"Image 1 of 2, kelso-browser: building.\n", "Image 1 of 2, kelso-browser: built in 0s.\n",
		"Image 2 of 2, kelso-browserd: building.\n", "Image 2 of 2, kelso-browserd: built in 0s.\n"} {
		if strings.Count(r.err, line) != 1 {
			t.Errorf("%q: %s", line, r.err)
		}
	}
	if strings.Contains(r.err, "\r") {
		t.Errorf("a log is written over: %q", r.err)
	}
}

// watched is an output that tells when it holds a text.
type watched struct {
	mu   sync.Mutex
	b    bytes.Buffer
	want string
	seen chan struct{}
	once sync.Once
}

func (w *watched) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	if strings.Contains(w.b.String(), w.want) {
		w.once.Do(func() { close(w.seen) })
	}
	return len(p), nil
}

// A terminal shows the time passed while it builds, on one line that no write makes wider than the terminal.
func TestATerminalShowsTheTimePassed(t *testing.T) {
	was := progressTick
	progressTick = time.Millisecond
	t.Cleanup(func() { progressTick = was })
	for _, width := range []int{0, 120, 50, 40, 10} {
		clock := &fakeClock{now: time.Now()}
		out := &watched{want: "building, 1m5s"[:min(14, cmp.Or(width, 80)-1)], seen: make(chan struct{})}
		inv := &invocation{env: Env{Stderr: out, Now: clock.Now}}
		if err := inv.timed("Image 1 of 2, kelso-browser", true, func() int { return width }, func() error {
			_ = clock.Sleep(t.Context(), 65*time.Second)
			select {
			case <-out.seen:
			case <-time.After(10 * time.Second):
				t.Errorf("%d columns: the time passed doesn't show", width)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		s := out.b.String()
		if strings.Count(s, "\n") != 1 || !strings.HasSuffix(s, "\n") || width != 10 && !strings.Contains(s, "built in 1m5s.") {
			t.Errorf("%d columns: %q", width, s)
		}
		shown := ""
		for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\r") {
			if len(l) >= cmp.Or(width, 80) {
				t.Fatalf("%d columns: a line of %d wraps: %q", width, len(l), l)
			}
			shown = l + shown[min(len(l), len(shown)):] // what stands on the line after this write
		}
		if last := strings.TrimRight(shown, " "); width != 10 && !strings.HasSuffix(last, "built in 1m5s.") {
			t.Errorf("%d columns: an earlier line shows through: %q", width, last)
		}
	}
}
