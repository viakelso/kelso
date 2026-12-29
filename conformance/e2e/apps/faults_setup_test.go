package apps

// The setup of the fault and latency tests on the shared harness (harness_test.go): an installation with a
// registered example app consented by the owner, and helpers to make subscriptions and watches, drain events, kill
// processes and stall the gateway's intake.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/dbfault"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// appRedirect is the example app's redirect URI (never dereferenced: the control hands the callback back).
const appRedirect = "https://localhost:4901/callback"

// appScopes are the scopes the example app is registered with and asks for.
var appScopes = []string{"ops:read", "ops:write", "events:read", "events:watch", "approvals:read"}

// watchClockEnv is the broker's kelso_e2e hook that puts its watch scheduler on the stack's fake clock
// (broker/cmd/kelso-broker/e2e_clock.go).
const watchClockEnv = "KELSO_E2E_WATCH_CLOCK"

// rateGroupsEnv is the broker's kelso_e2e hook that overrides rate group bursts
// (broker/cmd/kelso-broker/e2e_rategroups.go).
const rateGroupsEnv = "KELSO_E2E_RATE_GROUPS"

// rig is an installation with a consented example app.
type rig struct {
	t   *testing.T
	ctx context.Context
	env *Env
	s   *stack.Stack
	app *appclient.App
}

type rigOptions struct {
	// fakeClock restarts the broker on the fakes' clock (Options.WatchClock), so a test can jump it forward.
	fakeClock bool
	// slackStream puts the app-level token in the slack connection's stream slot (Options.SlackStream).
	slackStream bool
}

// newRig starts a fresh installation (New: the fault tests kill and restart its processes) and signs an example app in.
func newRig(t *testing.T, o rigOptions) *rig {
	t.Helper()
	env := New(t, Options{WatchClock: o.fakeClock, SlackStream: o.slackStream})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	app, err := appclient.New(env.S.Origin, appRedirect, env.HC)
	if err != nil {
		t.Fatal(err)
	}
	ra, err := env.S.RegisterApp(ctx, stack.AppSpec{Name: "Example app (faults)", RedirectURIs: []string{appRedirect},
		JWKS: app.JWKS(), Scopes: appScopes, Automation: "interactive"})
	if err != nil {
		t.Fatal(err)
	}
	app.ClientID = ra.ClientID
	r := &rig{t: t, ctx: ctx, env: env, s: env.S, app: app}
	if o.fakeClock {
		if err := stack.WaitFor("the broker's watch clock", 30*time.Second, func() (bool, error) {
			return strings.Contains(r.s.Broker.Run.Out.String(), watchClockEnv), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	r.signIn()
	return r
}

// as returns the rig for a subtest: its helpers fail t.
func (r *rig) as(t *testing.T) *rig {
	c := *r
	c.t = t
	return &c
}

// signIn runs the example app's code flow with the owner's consent to every connection.
func (r *rig) signIn() {
	r.t.Helper()
	f := r.app.Authorize(strings.Join(appScopes, " "))
	redirect, err := r.s.Consent(f.URL, "allow", nil)
	if err != nil {
		r.t.Fatalf("consent: %v", err)
	}
	cb, err := url.Parse(redirect)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.app.Exchange(r.ctx, f, cb.Query()); err != nil {
		r.t.Fatalf("exchange: %v", err)
	}
}

// do calls the API as the example app, refreshing its access token once when it was refused as expired.
func (r *rig) do(method, path string, in, out any) error {
	err := r.app.Do(r.ctx, method, path, in, out, nil)
	var pe *appclient.ProblemError
	if errors.As(err, &pe) && pe.Status == http.StatusUnauthorized {
		if rerr := r.app.Refresh(r.ctx); rerr != nil {
			return fmt.Errorf("%w (refresh: %w)", err, rerr)
		}
		err = r.app.Do(r.ctx, method, path, in, out, nil)
	}
	return err
}

// conn returns the connection id of a connector.
func (r *rig) conn(connector string) string {
	r.t.Helper()
	c, ok := r.env.Conns[connector]
	if !ok {
		r.t.Fatalf("no %s connection", connector)
	}
	return c.ID
}

// subscription creates a subscription of the example app.
func (r *rig) subscription(name string) string {
	r.t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	if err := r.do(http.MethodPost, "/v1/subscriptions", map[string]any{"name": name}, &out); err != nil {
		r.t.Fatalf("create subscription: %v", err)
	}
	return out.ID
}

// watchInfo is what the tests read of a watch.
type watchInfo struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	SourceStatus string `json:"source_status"`
	CapS         int    `json:"cap_s"`
}

// watch creates a watch of the example app feeding sub.
func (r *rig) watch(connector, kind string, args map[string]any, events []string, sub string) watchInfo {
	r.t.Helper()
	var w watchInfo
	if err := r.do(http.MethodPost, "/v1/watches", map[string]any{"connection": r.conn(connector), "kind": kind,
		"args": args, "events": events, "subscription": sub}, &w); err != nil {
		r.t.Fatalf("watch %s: %v", kind, err)
	}
	return w
}

// event is a delivered event: what the tests compare, and the raw JSON to search for scripted markers.
type event struct {
	ID   string
	Type string
	Raw  json.RawMessage
}

type eventPage struct {
	Events []json.RawMessage `json:"events"`
	Cursor string            `json:"cursor"`
	More   bool              `json:"more"`
}

func decodeEvents(raw []json.RawMessage) ([]event, error) {
	out := make([]event, 0, len(raw))
	for _, b := range raw {
		var e struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(b, &e); err != nil {
			return nil, err
		}
		out = append(out, event{ID: e.ID, Type: e.Type, Raw: b})
	}
	return out, nil
}

// poll is one pull: after ("" for the oldest unacked), up to limit events, waiting up to wait seconds.
func (r *rig) poll(sub, after string, limit, wait int) ([]event, string, bool, error) {
	q := url.Values{"limit": {fmt.Sprint(limit)}}
	if after != "" {
		q.Set("after", after)
	}
	if wait > 0 {
		q.Set("wait", fmt.Sprint(wait))
	}
	var p eventPage
	if err := r.do(http.MethodGet, "/v1/subscriptions/"+url.PathEscape(sub)+"/events?"+q.Encode(), nil, &p); err != nil {
		return nil, "", false, err
	}
	evs, err := decodeEvents(p.Events)
	return evs, p.Cursor, p.More, err
}

// ack acknowledges up to cursor.
func (r *rig) ack(sub, cursor string) {
	r.t.Helper()
	if err := r.do(http.MethodPost, "/v1/subscriptions/"+url.PathEscape(sub)+"/ack", map[string]string{"cursor": cursor}, nil); err != nil {
		r.t.Fatalf("ack: %v", err)
	}
}

// collector is a consumer that pulls, records and acks, as an example app does.
type collector struct {
	r   *rig
	sub string

	mu     sync.Mutex
	events []event
}

// drainUntil pulls and acks until done reports true for everything received so far, or the timeout passes. step,
// when set, runs between pulls (the latency probe moves the fake clock there).
func (c *collector) drainUntil(timeout time.Duration, step func(), done func([]event) bool) []event {
	c.r.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		got := slices.Clone(c.events)
		c.mu.Unlock()
		if done(got) {
			return got
		}
		if time.Now().After(deadline) {
			c.r.t.Fatalf("subscription %s: gave up after %v with %d events", c.sub, timeout, len(got))
		}
		if step != nil {
			step()
		}
		wait := 2
		if step != nil {
			wait = 0
		}
		evs, cur, _, err := c.r.poll(c.sub, "", 500, wait)
		if err != nil {
			c.r.t.Fatalf("pull: %v", err)
		}
		if len(evs) > 0 {
			c.mu.Lock()
			c.events = append(c.events, evs...)
			c.mu.Unlock()
			c.r.ack(c.sub, cur)
		} else if step != nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// settleWindow is how far the settle window moves the fake clock: past the broker's batch re-send interval (60 s)
// twice, so a re-send that was due when the scenario's markers had all arrived has landed.
const settleWindow = 150 * time.Second

// settle keeps reading after a scenario's markers have all arrived, so that a late re-send is seen: it moves the
// fake clock through settleWindow five seconds at a time, pulling and acking after each step, then reads until the
// subscription's queue is empty and a long-poll finds nothing. It returns everything the collector has received.
func (c *collector) settle() []event {
	c.r.t.Helper()
	pull := func(wait int) int {
		evs, cur, _, err := c.r.poll(c.sub, "", 500, wait)
		if err != nil {
			c.r.t.Fatalf("pull: %v", err)
		}
		if len(evs) > 0 {
			c.mu.Lock()
			c.events = append(c.events, evs...)
			c.mu.Unlock()
			c.r.ack(c.sub, cur)
		}
		return len(evs)
	}
	for moved := time.Duration(0); moved < settleWindow; moved += 5 * time.Second {
		c.r.env.Advance(5 * time.Second)
		time.Sleep(50 * time.Millisecond)
		for n := pull(0); n > 0; n = pull(0) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if err := stack.WaitFor("the queue to empty", time.Minute, func() (bool, error) {
		return pull(1) == 0 && c.r.queued(c.sub) == 0, nil
	}); err != nil {
		c.r.t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

// marked returns the events whose JSON contains marker.
func marked(evs []event, marker string) []event {
	var out []event
	for _, e := range evs {
		if strings.Contains(string(e.Raw), marker) {
			out = append(out, e)
		}
	}
	return out
}

// kill ends a process with SIGKILL: no shutdown, no flush, no goodbye on the tunnel.
func kill(t *testing.T, p *stack.Proc) {
	t.Helper()
	if err := p.Cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill %s: %v", p.Name, err)
	}
	<-p.Done
}

// intakeStall holds a watch batch between its receipt and its commit (so before its WatchAck): dbfault.Stall.
type intakeStall struct {
	r *rig
	s *dbfault.Stall
}

// stallIntake takes the lock (dbfault.Stall).
func (r *rig) stallIntake() *intakeStall {
	r.t.Helper()
	s, err := dbfault.StallIntake(r.ctx, r.s.DB)
	if err != nil {
		r.t.Fatal(err)
	}
	return &intakeStall{r: r, s: s}
}

// waitBlocked waits until a batch transaction of the gateway waits on the lock, and returns its backends.
func (st *intakeStall) waitBlocked(timeout time.Duration) []int32 {
	st.r.t.Helper()
	var pids []int32
	err := stack.WaitFor("a watch batch to reach the stalled intake", timeout, func() (bool, error) {
		var err error
		pids, err = dbfault.Blocked(st.r.ctx, st.r.s.DB)
		return len(pids) > 0, err
	})
	if err != nil {
		st.r.t.Fatal(err)
	}
	return pids
}

// release drops the lock; safe to call more than once.
func (st *intakeStall) release() { st.s.Release() }

// terminate ends backends (a killed gateway's batch transactions, so they can't commit after the lock goes).
func (r *rig) terminate(pids []int32) {
	r.t.Helper()
	if err := dbfault.Terminate(r.ctx, r.s.DB, pids); err != nil {
		r.t.Fatal(err)
	}
}

// queued counts the subscription's queued events (acked events are deleted).
func (r *rig) queued(sub string) int {
	r.t.Helper()
	n, err := dbfault.Queued(r.ctx, r.s.DB, sub)
	if err != nil {
		r.t.Fatal(err)
	}
	return n
}

// batches counts the watch batches the gateway accepted for the sources of a subscription's watches.
func (r *rig) batches(sub string) int {
	r.t.Helper()
	n, err := dbfault.Batches(r.ctx, r.s.DB, sub)
	if err != nil {
		r.t.Fatal(err)
	}
	return n
}

// waitBatchAccepted waits until the gateway accepted a batch for the subscription's sources beyond the first n: a
// batch is recorded in the transaction that queues its events, so its events are then queued or deduped.
func (r *rig) waitBatchAccepted(sub string, n int) {
	r.t.Helper()
	if err := stack.WaitFor("the restarted broker's batch to be accepted", 2*time.Minute, func() (bool, error) {
		return r.batches(sub) > n, nil
	}); err != nil {
		r.t.Fatalf("%v (accepted %d, before the restart %d)", err, r.batches(sub), n)
	}
}

// dbDiag logs the database sessions that aren't idle, for a failure's diagnosis.
func (r *rig) dbDiag() {
	lines, err := dbfault.Busy(context.WithoutCancel(r.ctx), r.s.DB)
	if err != nil {
		r.t.Logf("db diag: %v", err)
	}
	for _, l := range lines {
		r.t.Logf("db: %s", l)
	}
}
