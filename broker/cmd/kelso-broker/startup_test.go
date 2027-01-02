package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testDeadline fails a test that hangs; no assertion rests on how long anything takes.
const testDeadline = 30 * time.Second

// waitSignal is a log sink that closes seen when a process says it waits for the state file.
type waitSignal struct{ seen chan struct{} }

func (w *waitSignal) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("waiting for it")) {
		close(w.seen) // logged once per wait: a second line panics
	}
	return len(b), nil
}

type result struct {
	out, errs string
	code      int
}

// background runs a command line that is expected to wait for the state file; waiting closes when it says so, which it
// does at KELSO_BROKER_LOG_LEVEL=warn too.
func (h *host) background(ctx context.Context, started func(*app), args ...string) (waiting chan struct{}, done chan result) {
	waiting, done = make(chan struct{}), make(chan result, 1)
	opts := h.opts
	opts.started = started
	opts.log = slog.New(slog.NewTextHandler(&waitSignal{seen: waiting}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	go func() {
		var out, errb bytes.Buffer
		e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, opts: opts, getenv: func(string) string { return "" }}
		code := cli(ctx, append([]string{"--state-dir", h.dir}, args...), e)
		done <- result{out.String(), errb.String(), code}
	}()
	return waiting, done
}

func recv[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(testDeadline):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// openStoreFile opens the joined broker's state as a local command or a starting broker does, holding its lock.
func (h *host) openStoreFile() *app {
	h.t.Helper()
	a, err := openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

// TestStatusWithoutABroker: with no broker answering, status never opens the state file. It answers while another
// process (a starting broker) holds the lock, and when the file can't be opened at all.
func TestStatusWithoutABroker(t *testing.T) {
	h := newHost(t)
	h.join()
	check := func(when string) {
		t.Helper()
		var st statusJSON
		if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil {
			t.Fatal(err)
		}
		if st.Running || st.Connected || st.BrokerID == "" || st.SAS == "" || st.Gateway != h.gw.URL || st.Keyset != nil || st.Version != "" {
			t.Fatalf("%s: %+v", when, st)
		}
	}
	check("stopped")
	a := h.openStoreFile()
	check("starting")
	a.close()
	if err := os.WriteFile(filepath.Join(h.dir, storeFile), []byte("not a state file"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("unreadable state file")
}

// TestRunWaitsForTheStateFile: a broker that starts while a local command holds the state file waits for it, however
// long that takes, and then runs. A local command that waited behind the starting broker is answered by it.
func TestRunWaitsForTheStateFile(t *testing.T) {
	h := newHost(t)
	h.join()
	holder := h.openStoreFile()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan *app, 1)
	waiting, done := h.background(ctx, func(a *app) { started <- a }, "run")
	recv(t, "run to wait for the lock", waiting)
	holder.close()
	recv(t, "run to start", started)
	var st statusJSON
	if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil || !st.Running || st.Version != version {
		t.Fatalf("status of the running broker: %+v %v", st, err)
	}
	cancel()
	if r := recv(t, "run to stop", done); r.code != 0 {
		t.Fatalf("run: %+v", r)
	}
}

// TestRunStopsWhileWaiting: a stop signal ends the wait for the state file, as a clean stop.
func TestRunStopsWhileWaiting(t *testing.T) {
	h := newHost(t)
	h.join()
	holder := h.openStoreFile()
	defer holder.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiting, done := h.background(ctx, nil, "run")
	recv(t, "run to wait for the lock", waiting)
	cancel()
	if r := recv(t, "run to stop", done); r.code != 0 {
		t.Fatalf("run: %+v", r)
	}
}

// TestCommandWaitsForAStartingBroker: a local command that finds the state file held, but no control socket yet, is
// answered by the broker once it listens, rather than waiting for a lock the broker keeps.
func TestCommandWaitsForAStartingBroker(t *testing.T) {
	h := newHost(t)
	h.join()
	starting := h.openStoreFile() // a broker between opening its state and listening
	waiting, done := h.background(context.Background(), nil, "connection", "list")
	recv(t, "the command to wait", waiting)
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func() { ran <- starting.run(ctx) }()
	if r := recv(t, "the command's answer", done); r.code != 0 || strings.TrimSpace(r.out) != "[]" {
		t.Errorf("connection list: %+v", r)
	}
	cancel()
	if err := recv(t, "the broker to stop", ran); err != nil {
		t.Error(err)
	}
	starting.close()
}

// TestSecondBrokerIsRefused: a broker started beside a running one, or a join over it, fails at once and says why: the
// running broker keeps the lock for as long as it runs.
func TestSecondBrokerIsRefused(t *testing.T) {
	h := newHost(t)
	h.join()
	h.run()
	_, done := h.background(context.Background(), nil, "run")
	if r := recv(t, "the second run to fail", done); r.code != 1 || !strings.Contains(r.errs, "another kelso-broker is running") {
		t.Fatalf("second run: %+v", r)
	}
	if err := initStoreAgain(h); !errors.Is(err, errDaemonRunning) {
		t.Fatalf("a join over a running broker: %v, want errDaemonRunning", err)
	}
}

// initStoreAgain is the part of a re-join that opens the state file.
func initStoreAgain(h *host) error {
	cfg, _, err := loadBroker(h.dir)
	if err != nil {
		return err
	}
	id, err := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	if err != nil {
		return err
	}
	return initStore(context.Background(), h.dir, cfg, id, h.opts.log, nil, nil, false, func() error { return nil })
}
