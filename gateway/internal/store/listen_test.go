package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
)

func TestListenRefusesBadChannels(t *testing.T) {
	var s *store.Store // the name is checked before the pool is touched
	for _, ch := range []string{"", "Kelso", "a;b", "kelso events", "x\x00", string(make([]byte, 64))} {
		if err := s.Listen(context.Background(), ch, func(string) {}); !errors.Is(err, store.ErrBadChannel) {
			t.Errorf("Listen(%q) = %v, want ErrBadChannel", ch, err)
		}
	}
}

func TestListenDeliversNotificationsOnOneConnection(t *testing.T) {
	db, s := open(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan string, 16)
	done := make(chan error, 1)
	go func() { done <- s.Listen(ctx, "kelso_listen_test", func(p string) { got <- p }) }()

	recv := func() string {
		t.Helper()
		select {
		case p := <-got:
			return p
		case <-time.After(10 * time.Second):
			t.Fatal("no notification")
			return ""
		}
	}
	if p := recv(); p != "" {
		t.Fatalf("first call = %q, want the empty re-check call", p)
	}
	// A notification sent inside a transaction arrives only after the commit.
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_notify('kelso_listen_test', 'wsp_x:sub_y')`); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		t.Fatalf("notification %q before commit", p)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if p := recv(); p != "wsp_x:sub_y" {
		t.Fatalf("payload = %q", p)
	}
	// The listener holds its own connection: the pool (2) still serves queries.
	for range 3 {
		if err := s.Ping(ctx); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Listen = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Listen did not return")
	}
}

func TestListenReconnectsAfterTheConnectionDies(t *testing.T) {
	db, s := open(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 16)
	go func() { _ = s.Listen(ctx, "kelso_listen_kill", func(p string) { got <- p }) }()
	wait := func(want string) {
		t.Helper()
		deadline := time.After(15 * time.Second)
		for {
			select {
			case p := <-got:
				if p == want {
					return
				}
			case <-deadline:
				t.Fatalf("no %q", want)
			}
		}
	}
	wait("")
	if _, err := db.Admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE query LIKE 'LISTEN%kelso_listen_kill%' AND pid <> pg_backend_pid()`); err != nil {
		t.Fatal(err)
	}
	wait("")           // reconnected: the caller is told to re-check
	wholePool(t, s, 2) // neither the first connection nor the second one keeps a turn
	// Notify until one arrives: the re-check call can precede LISTEN's effect by nothing, but be generous.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := db.Admin.Exec(ctx, `SELECT pg_notify('kelso_listen_kill', 'again')`); err != nil {
			t.Fatal(err)
		}
		select {
		case p := <-got:
			if p == "again" {
				return
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("no notification after reconnecting")
}
