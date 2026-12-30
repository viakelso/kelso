package store

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// Listen lets a package (events, for its long-polls: 23 Pull and long-poll)
// wait for Postgres notifications without touching pgx itself.

// ErrBadChannel is returned by Listen for a channel name outside ^[a-z_]{1,63}$.
var ErrBadChannel = errors.New("store: invalid notification channel name")

var channelName = regexp.MustCompile(`^[a-z_]{1,63}$`)

// Listen backoff bounds between reconnection attempts.
const (
	listenMinBackoff = 100 * time.Millisecond
	listenMaxBackoff = 10 * time.Second
)

// Listen takes one connection out of the pool for as long as ctx lasts, runs LISTEN channel on it and calls fn with
// the payload of every notification, in order, from this goroutine. It is meant to run once per process per channel:
// waiters register with the caller, never with the database, so any number of them share this one connection.
//
// After every (re)connection fn is called with "", before any payload: notifications sent while the connection was
// down are lost, so the caller should re-check everything it waits for. A lost connection is re-established with
// exponential backoff (100 ms to 10 s). Listen returns ctx's error when ctx ends, or ErrBadChannel at once.
//
// The connection is not workspace-scoped: LISTEN reads no table, and payloads are whatever the NOTIFY sender put there
// (by convention ids only, never content). Errors and logs never contain the DSN.
func (s *Store) Listen(ctx context.Context, channel string, fn func(payload string)) error {
	if !channelName.MatchString(channel) {
		return ErrBadChannel
	}
	backoff := listenMinBackoff
	for {
		connected, err := s.listenOnce(ctx, channel, fn)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = err // the connection is gone; reconnect (redacted errors carry nothing to report beyond that)
		if connected {
			backoff = listenMinBackoff
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		backoff = min(backoff*2, listenMaxBackoff)
	}
}

// listenOnce holds one connection until it fails or ctx ends. connected reports whether LISTEN succeeded.
func (s *Store) listenOnce(ctx context.Context, channel string, fn func(string)) (connected bool, err error) {
	pc, done, err := s.pool.acquire(ctx, "")
	if err != nil {
		return false, err
	}
	// Hijack takes the connection out of the pool for good: a LISTENing session never goes back to other users.
	conn := pc.Hijack()
	done()
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
		return false, redact(err)
	}
	fn("")
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return true, redact(err)
		}
		fn(n.Payload)
	}
}
