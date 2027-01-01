package main

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/containers"
	"viakelso.com/kelso/browser/internal/host"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
)

// A second worker with the state of one that runs ends at once: it opens no backend, which would end the first one's
// browsers, and leaves the sockets alone. Neither does a worker whose memory can't be opened.
func TestASecondWorkerTouchesNothing(t *testing.T) {
	state, sockets := t.TempDir(), t.TempDir()
	socket := filepath.Join(sockets, "a-session")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opened := false
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	o := options{state: state, sockets: sockets, name: "test",
		limits: limits{streams, window, window}, writeTime: time.Second, stopTime: time.Second, viewers: host.DefaultViewers, rate: host.DefaultRate,
		open: func(context.Context, containers.Config) (backend.Backend, error) {
			opened = true
			return nil, errors.New("no backend in this test")
		}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := os.WriteFile(filepath.Join(state, rootsFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.CA().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	enrolNow(t, g, state)
	if err := os.Rename(filepath.Join(state, memoryDir), filepath.Join(state, "away")); err != nil {
		t.Fatal(err)
	}
	if err := run(o, log, nil, io.Discard); opened || err == nil {
		t.Fatalf("without a memory: %v, and the backend was opened: %v", err, opened)
	}
	if err := os.Rename(filepath.Join(state, "away"), filepath.Join(state, memoryDir)); err != nil {
		t.Fatal(err)
	}
	first, err := own(state) // the worker that runs
	if err != nil {
		t.Fatal(err)
	}
	if err := run(o, log, nil, io.Discard); !errors.Is(err, errOwned) || opened {
		t.Errorf("a second worker: %v, and the backend was opened: %v", err, opened)
	}
	key := o
	key.key = true
	if err := run(key, log, nil, io.Discard); !errors.Is(err, errOwned) {
		t.Errorf("a key beside a worker: %v", err)
	}
	if _, err := os.Stat(socket); err != nil {
		t.Errorf("the first worker's socket: %v", err)
	}
	_ = first.Close()
	if err := run(o, log, nil, io.Discard); !opened || errors.Is(err, errOwned) {
		t.Errorf("once the first has ended: %v, and the backend was opened: %v", err, opened)
	}
}

// A worker never starts with limits that one HTTP/2 connection can't keep: the promise that unread data can't stop control
// would then not hold.
func TestLimits(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		l  limits
		ok bool
	}{
		{limits{streams, window, window}, true},
		{limits{126, 16 * mib, 16 * mib}, true},
		{limits{127, 16 * mib, 16 * mib}, false}, // each within its bounds, but more than 2^31 - 1 together
		{limits{256, 16 * mib, 16 * mib}, false},
		{limits{0, mib, mib}, false},
		{limits{257, 64 << 10, 64 << 10}, false},
		{limits{1, 32 << 10, mib}, false},
		{limits{1, mib, 32 << 20}, false},
	} {
		if err := c.l.check(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.l, err)
		}
	}
}
