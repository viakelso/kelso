package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/deadline"
)

// The test binary is the command when this is set; the value is where every connection really goes.
const asCommand = "KELSO_TEST_EGRESS_TO"

func TestMain(m *testing.M) {
	to := os.Getenv(asCommand)
	if to == "" {
		os.Exit(m.Run())
	}
	err := run(os.Stdin, os.Stdout, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, to)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// process is the command, running on its own, with one connection open through it.
type process struct {
	cmd           *exec.Cmd
	in            io.WriteCloser
	browser, host net.Conn
	exited        chan error
}

func begin(t *testing.T, until time.Duration) *process {
	t.Helper()
	far, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	p := &process{cmd: exec.Command(os.Args[0]), exited: make(chan error, 1)} //nolint:gosec // this test binary
	p.cmd.Env = append(os.Environ(), asCommand+"="+far.Addr().String())
	p.cmd.Stderr = os.Stderr
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	cfg, _ := json.Marshal(config{Listen: "127.0.0.1:0", Hosts: []string{"104.192.141.1"}})
	if _, err := fmt.Fprintf(p.in, "%s\n", cfg); err != nil {
		t.Fatal(err)
	}
	if err := deadline.Send(p.in, until); err != nil {
		t.Fatal(err)
	}
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	go func() { p.exited <- p.cmd.Wait() }()
	if p.browser, err = net.Dial("tcp", strings.TrimSpace(addr)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.browser.Close() })
	if _, err := p.browser.Write([]byte{5, 1, 0, 5, 1, 0, 1, 104, 192, 141, 1, 1, 187}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(p.browser, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	if p.host, err = far.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.host.Close() })
	return p
}

func (p *process) wait(t *testing.T) {
	t.Helper()
	select {
	case err := <-p.exited:
		if err != nil {
			t.Errorf("exited with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("still running")
	}
	_ = p.host.SetReadDeadline(time.Now().Add(10 * time.Second))
	if b, _ := io.ReadAll(p.host); len(b) != 0 {
		t.Errorf("the host got %q after the end", b)
	}
}

// Nobody has to be there for the end: whoever started the process hangs, or is gone.
func TestEndsWithoutTheDaemon(t *testing.T) {
	t.Run("it hangs", func(t *testing.T) {
		until := deadline.Now() + 2*time.Second
		p := begin(t, until)
		p.wait(t)
		if deadline.Now() < until {
			t.Error("ended early")
		}
	})
	t.Run("it is gone", func(t *testing.T) {
		p := begin(t, deadline.Now()+deadline.Max)
		_ = p.in.Close()
		p.wait(t)
	})
}

// A bad host is refused before anything opens, also when a good answer follows and the input stays open.
func TestABadHostOpensNothing(t *testing.T) {
	in, feed := io.Pipe()
	defer feed.Close()
	go func() {
		_, _ = fmt.Fprintf(feed, "%s\n%d\n", `{"listen":"127.0.0.1:0","hosts":["**"]}`, deadline.Now()+time.Minute)
	}()
	var out strings.Builder
	done := make(chan error, 1)
	go func() { done <- run(in, &out, nil) }()
	select {
	case err := <-done:
		if err == nil || out.Len() != 0 {
			t.Errorf("%v, listening on %q", err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Error("the bad host was taken")
		_ = feed.Close()
		<-done //nolint:errcheck // whatever it ends with, it took the bad host
	}
}

// A private address is allowed by name, but never one of the proxy's own networks: that is where the machine and the
// other containers are.
func TestOwnNetworkIsRefused(t *testing.T) {
	near, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	in, feed := io.Pipe()
	out, print := io.Pipe()
	defer feed.Close() // ends the proxy
	go func() { _ = run(in, print, nil) }()
	cfg, _ := json.Marshal(config{Listen: "127.0.0.1:0", Hosts: []string{near.Addr().String()}, Private: []string{"127.0.0.1"}})
	if _, err := fmt.Fprintf(feed, "%s\n", cfg); err != nil {
		t.Fatal(err)
	}
	if err := deadline.Send(feed, deadline.Now()+time.Minute); err != nil {
		t.Fatal(err)
	}
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", strings.TrimSpace(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := near.Addr().(*net.TCPAddr).Port
	_, _ = c.Write([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	var b [12]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[3] != 2 {
		t.Errorf("reply %d, %v; want 2, not allowed", b[3], err)
	}
}

// Without an answer there is no way out at all, not even a port.
func TestNothingOpensBeforeTheFirstAnswer(t *testing.T) {
	for name, in := range map[string]string{
		"no answer":       `{"listen":"127.0.0.1:0"}` + "\n",
		"an old answer":   `{"listen":"127.0.0.1:0"}` + "\n1\n",
		"an unknown word": `{"listen":"127.0.0.1:0","allow_all":true}` + "\n",
		"nothing":         "",
	} {
		var out strings.Builder
		if err := run(strings.NewReader(in), &out, nil); err == nil || out.Len() != 0 {
			t.Errorf("%s: %v, listening on %q", name, err, out.String())
		}
	}
}
