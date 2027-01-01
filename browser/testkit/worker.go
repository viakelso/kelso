// Package testkit connects the real browser worker core to a gateway in integration tests.
package testkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/host"
	"viakelso.com/kelso/browser/internal/journal"
	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/pkg/clock"
)

func connect(t *testing.T, c clock.Clock, url string, client *http.Client, b backend.Backend) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "memory")
	if err := memory.Create(path); err != nil {
		t.Fatal(err)
	}
	mem, err := memory.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	j, err := journal.Open(filepath.Join(dir, "journal"), c)
	if err != nil {
		t.Fatal(err)
	}
	h := host.New(host.Config{Version: "0.0.0", Backend: b, Memory: mem, Journal: j, Slots: 2, Now: deadline.Now, Clock: c, Log: slog.New(slog.DiscardHandler)})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Connect(ctx, browserhostv1connect.NewLinkClient(client, url)) }()
	t.Cleanup(func() {
		cancel()
		<-done
		ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := h.Close(ctx); err != nil {
			t.Error(err)
		}
		if err := errors.Join(mem.Close(), j.Close()); err != nil {
			t.Error(err)
		}
	})
}
