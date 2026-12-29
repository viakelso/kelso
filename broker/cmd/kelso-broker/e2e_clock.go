//go:build kelso_e2e

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"viakelso.com/kelso/pkg/clock"
)

// e2eWatchClockEnv names the variable of the end-to-end watch clock. Like KELSO_E2E_SERVICES it is compiled in only
// with the kelso_e2e build tag; conformance/e2e/apps checks that the default build doesn't contain it.
const e2eWatchClockEnv = "KELSO_E2E_WATCH_CLOCK"

// e2eClockPoll is how often the follower reads the test's clock.
const e2eClockPoll = 20 * time.Millisecond

// e2eWatchClock puts the broker's watch scheduler and stream host on the end-to-end test's fake clock, on which
// the latency probe measures: KELSO_E2E_WATCH_CLOCK is the loopback http URL of a clock
// that answers GET with {"now": RFC 3339} (the dev stack control's /clock). The broker follows it with a clock.Fake,
// so poll cadences, backoff and idle slowdown run on the test's time and timers fire as the test advances it. What
// takes watch.Config.Clock moves with it: the watch scheduler and its stream host, its emitter (the batch re-send
// interval) and the poll summaries. Grants, the tunnel, receipts, the ceiling limiter and everything else stay on
// real time.
func e2eWatchClock(e *env) error {
	raw := os.Getenv(e2eWatchClockEnv)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return fmt.Errorf("%s: want a loopback http URL", e2eWatchClockEnv)
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s: %s is not a loopback address", e2eWatchClockEnv, u.Hostname())
	}
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	var now time.Time
	deadline := time.Now().Add(30 * time.Second)
	for {
		if now, err = readE2EClock(hc, u.String()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: %w", e2eWatchClockEnv, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	f := clock.NewFake(now)
	_, _ = fmt.Fprintln(e.stderr, "kelso-broker: WARNING: end-to-end test build: the watch scheduler follows the "+
		e2eWatchClockEnv+" clock; never run this binary in production")
	// The follower has no stop: it lives as long as the process, which in this build is a test's broker that the
	// test kills.
	go func() {
		t := time.NewTicker(e2eClockPoll)
		defer t.Stop()
		for range t.C {
			if now, err := readE2EClock(hc, u.String()); err == nil {
				f.Set(now) // never back
			}
		}
	}()
	e.opts.watchClock = f
	return nil
}

func readE2EClock(hc *http.Client, u string) (time.Time, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil) //nolint:gosec // G704: u is checked to be loopback http (e2eWatchClock)
	if err != nil {
		return time.Time{}, err
	}
	res, err := hc.Do(req) //nolint:gosec // G704: as above
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("clock answered %d", res.StatusCode)
	}
	var out struct {
		Now time.Time `json:"now"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out); err != nil {
		return time.Time{}, err
	}
	if out.Now.IsZero() {
		return time.Time{}, errors.New("clock answered no time")
	}
	return out.Now, nil
}
