package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// An entry's write outlives its caller, but not forever: the caller's end doesn't cancel it, a deadline does.
func TestDetachedOutlivesTheCallerWithinABound(t *testing.T) {
	type key struct{}
	for name, detach := range map[string]func(context.Context, core.WorkspaceID, core.AuditKind, func(context.Context) error) error{
		"ran": audit.Ran, "step": audit.Step, "refused": audit.Refused} {
		gone, leave := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
		leave()
		if err := detach(gone, "wsp_t", core.AuditCall, func(ctx context.Context) error {
			if ctx.Err() != nil {
				t.Errorf("%s: the caller's end cancelled the write", name)
			}
			if ctx.Value(key{}) != "v" {
				t.Errorf("%s: the caller's values are lost", name)
			}
			if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > audit.DetachedTimeout {
				t.Errorf("%s: deadline %v, %v", name, dl, ok)
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
}

// burst is a log whose appends stall, a pool of the smallest default size, and a detacher.
type burst struct {
	*env
	st   *store.Store
	d    audit.Detacher
	logs *bytes.Buffer // slog's handler serializes the writes; read once the writers are done
	gone context.Context
}

func newBurst(t *testing.T, limit time.Duration, waiting int) *burst {
	t.Helper()
	b := &burst{env: setup(t), logs: &bytes.Buffer{}}
	var err error
	if b.st, err = store.Open(context.Background(), b.db.AppDSN, store.Options{MaxConns: 4, AcquireTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.st.Close)
	b.d = audit.NewDetacher(limit, waiting, slog.New(slog.NewTextHandler(b.logs, nil)))
	b.log.Use(b.d)
	gone, leave := context.WithCancel(context.Background())
	leave()
	b.gone = gone
	return b
}

func (b *burst) append(ctx context.Context, kind core.AuditKind) error {
	e := b.entry(1)
	e.Kind = kind
	return b.st.WithWorkspace(ctx, b.wsp, func(q *store.Queries) error { return b.log.Append(ctx, q, e) })
}

func (b *burst) ran() error {
	return b.d.Ran(b.gone, b.wsp, core.AuditCall, func(ctx context.Context) error { return b.append(ctx, core.AuditCall) })
}

func (b *burst) refused() error {
	return b.d.Refused(b.gone, b.wsp, core.AuditRefusal, func(ctx context.Context) error { return b.append(ctx, core.AuditRefusal) })
}

// entries returns the log's entries, everything appended sequenced.
func (b *burst) entries(t *testing.T) (out []map[string]any) {
	t.Helper()
	b.settle(t)
	page, err := b.log.List(context.Background(), b.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range page.Items {
		var e map[string]any
		if err := json.Unmarshal(audit.Body(r), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// While the log is stalled, a burst of callers that have gone, with calls that ran and refusals, leaves the smallest
// default pool with a connection for everyone else and ends within the time limit. Every entry it lost is reported
// without its content, fails the readiness check, and is counted by an entry of the log once that works again.
func TestDetachedBurstOnAStalledDatabase(t *testing.T) {
	const ran, refused, limit = 10, 30, 3 * time.Second
	b := newBurst(t, limit, 1000)
	health := b.log.LossHealth(b.wsp)
	if err := health(context.Background()); err != nil {
		t.Fatal(err)
	}
	resume := storetest.StallAudit(t, b.db)
	start := time.Now()
	errs := make(chan error, ran+refused)
	var wg sync.WaitGroup
	for range ran {
		wg.Go(func() { errs <- b.ran() })
	}
	for range refused {
		wg.Go(func() { errs <- b.refused() })
	}
	for time.Since(start) < limit/2 {
		if err := b.st.WithWorkspace(context.Background(), b.wsp, func(*store.Queries) error { return nil }); err != nil {
			t.Errorf("another request during the burst: %v", err)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	close(errs)
	if took := time.Since(start); took > 3*limit {
		t.Errorf("the burst took %v with a limit of %v", took, limit)
	}
	for err := range errs {
		if err == nil {
			t.Fatal("a write succeeded on a stalled log")
		}
	}
	out := b.logs.String()
	if n := strings.Count(out, "\n"); n != ran+refused || !strings.Contains(out, fmt.Sprintf("lost_since_start=%d\n", ran+refused)) {
		t.Errorf("%d lines for %d lost entries:\n%s", n, ran+refused, out)
	}
	if strings.Contains(out, "Comment") || strings.Contains(out, "usr_alice") {
		t.Errorf("an entry's content is in the log:\n%s", out)
	}
	if err := health(context.Background()); err == nil || !strings.Contains(err.Error(), "40 audit entries were lost") {
		t.Errorf("the readiness check: %v", err)
	}

	resume()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for next, err := b.log.Round(ctx, b.wsp); ctx.Err() == nil; next, err = b.log.Round(ctx, b.wsp) {
			if err != nil || next <= 0 {
				next = 50 * time.Millisecond
			}
			select {
			case <-ctx.Done():
			case <-time.After(next):
			}
		}
	}()
	for deadline := time.Now().Add(20 * time.Second); health(context.Background()) != nil && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	<-done
	if err := health(context.Background()); err != nil {
		t.Errorf("after the stall: %v", err)
	}
	all := b.entries(t)
	if len(all) != 1 || all[0]["event"] != audit.EventEntriesLost {
		t.Fatalf("the log after the stall: %+v", all)
	}
	f := all[0]
	if lost := fmt.Sprint(f["lost"]); lost != fmt.Sprintf("map[call:%d refusal:%d]", ran, refused) {
		t.Errorf("lost: %s", lost)
	}
	from, err1 := time.Parse(time.RFC3339Nano, fmt.Sprint(f["from"]))
	to, err2 := time.Parse(time.RFC3339Nano, fmt.Sprint(f["to"]))
	if err := errors.Join(err1, err2); err != nil || from.Before(start.Add(-time.Second)) || !to.After(from) || to.After(start.Add(3*limit)) {
		t.Errorf("between %v and %v, started %v: %v", f["from"], f["to"], start, err)
	}
}

// A call that ran keeps its entry behind a burst of refusals that use up their whole time limit.
func TestRefusalsNeverCostTheEntryOfWhatRan(t *testing.T) {
	const limit = 3 * time.Second
	b := newBurst(t, limit, 1000)
	var wg sync.WaitGroup
	turn := make(chan struct{}, 10)
	for range audit.RanTurns + audit.RefusedTurns { // refusals that hold any turn they get to the end
		wg.Go(func() {
			_ = b.d.Refused(b.gone, b.wsp, core.AuditRefusal, func(ctx context.Context) error {
				turn <- struct{}{}
				<-ctx.Done()
				return ctx.Err()
			})
		})
	}
	<-turn
	time.Sleep(100 * time.Millisecond) // the others have theirs, if there are more
	for range 200 {
		wg.Go(func() { _ = b.refused() })
	}
	start := time.Now()
	if err := b.ran(); err != nil {
		t.Errorf("the call that ran: %v", err)
	}
	if took := time.Since(start); took > limit/2 {
		t.Errorf("the call that ran waited %v for refusals", took)
	}
	wg.Wait()
	n := 0
	for _, e := range b.entries(t) {
		if e["kind"] == string(core.AuditCall) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d entries of the call that ran", n)
	}
}

// Only so many refusals wait: the next one is dropped at once, and counted.
func TestRefusalsWaitingAreLimited(t *testing.T) {
	d := audit.NewDetacher(time.Second, 1, slog.New(slog.DiscardHandler))
	in, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = d.Refused(context.Background(), "wsp_t", core.AuditAuth, func(context.Context) error { close(in); <-release; return nil })
	})
	<-in
	ran := make(chan error, 2)
	for range 2 { // one waits, one is too many
		wg.Go(func() {
			ran <- d.Refused(context.Background(), "wsp_t", core.AuditAuth, func(context.Context) error { return nil })
		})
	}
	if err := <-ran; err == nil {
		t.Error("the refusal over the limit was written")
	}
	close(release)
	if err := <-ran; err != nil {
		t.Errorf("the refusal that waited: %v", err)
	}
	wg.Wait()
}

// A write inside another one, or inside its caller's open transaction, doesn't wait for a turn: what it would wait for
// may be waiting for it. A loss inside another write counts once.
func TestDetachedNeverWaitsForItself(t *testing.T) {
	e := setup(t)
	d := audit.NewDetacher(time.Second, 1, slog.New(slog.DiscardHandler))
	e.log.Use(d)
	ok := func(ctx context.Context) error { return ctx.Err() }
	bg := context.Background()
	var full func(n int, then func())
	full = func(n int, then func()) { // hold every turn of what ran
		if n == 0 {
			then()
			return
		}
		_ = d.Ran(bg, e.wsp, core.AuditCall, func(context.Context) error { full(n-1, then); return nil })
	}
	full(audit.RanTurns, func() {
		if err := e.st.WithWorkspace(bg, e.wsp, func(q *store.Queries) error {
			return d.Ran(store.Join(bg, q), e.wsp, core.AuditCall, ok)
		}); err != nil {
			t.Errorf("a write in the caller's transaction: %v", err)
		}
		if err := d.Ran(bg, e.wsp, core.AuditCall, ok); err == nil {
			t.Error("a write of its own took no turn")
		}
	})
	lost := errors.New("lost")
	if err := d.Ran(bg, e.wsp, core.AuditCall, func(ctx context.Context) error {
		if err := d.Ran(ctx, e.wsp, core.AuditCall, ok); err != nil {
			t.Errorf("a write inside another: %v", err)
		}
		return d.Ran(ctx, e.wsp, core.AuditCall, func(context.Context) error { return lost })
	}); !errors.Is(err, lost) {
		t.Errorf("error %v", err)
	}
	if err := e.log.LossHealth(e.wsp)(bg); err == nil || !strings.HasPrefix(err.Error(), "2 audit entries") {
		t.Errorf("losses: %v", err) // the write without a turn, and the one inside another
	}
}

// spend waits as an entry's write does on a slow (d) or, without d, a stalled database.
func spend(d time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		var done <-chan time.Time
		if d > 0 {
			done = time.After(d)
		}
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// All entries of one request together take no longer than the limit and the reserve, one after another or at the same
// time and however slow each is. What comes after is lost at once and counted. Another request has a limit of its own.
func TestOneRequestHasOneLimit(t *testing.T) {
	const limit, reserve = 30 * time.Second, 15 * time.Second
	for name, burst := range map[string]func(ctx context.Context, d audit.Detacher) (failed int){
		"slow, one after another": func(ctx context.Context, d audit.Detacher) (failed int) {
			for range 40 {
				if d.Ran(ctx, "wsp_t", core.AuditCall, spend(limit/4)) != nil {
					failed++
				}
			}
			return failed
		},
		"one that stalls, another during it": func(ctx context.Context, d audit.Detacher) (failed int) {
			first := make(chan error)
			go func() { first <- d.Ran(ctx, "wsp_t", core.AuditCall, spend(0)) }()
			time.Sleep(limit * 3 / 4)
			if d.Ran(ctx, "wsp_t", core.AuditCall, spend(0)) != nil {
				failed++
			}
			if <-first != nil {
				failed++
			}
			return failed
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				d := audit.NewDetacher(limit, 10, slog.New(slog.NewTextHandler(&logs, nil)))
				ctx := audit.OneLimit(context.Background())
				start := time.Now()
				failed := burst(ctx, d)
				if took := time.Since(start); took > limit+reserve {
					t.Errorf("the entries of one request took %v", took)
				}
				if failed == 0 || strings.Count(logs.String(), "an entry was lost") != failed {
					t.Errorf("%d entries failed, logged:\n%s", failed, logs.String())
				}
				if err := d.Ran(audit.OneLimit(ctx), "wsp_t", core.AuditCall, spend(limit/4)); err != nil {
					t.Errorf("another request shares the limit: %v", err)
				}
			})
		})
	}
}

// A request's reads, refusals and other late writes may use up its limit. The entry of the call that ran after them is
// written all the same: they never get the reserve.
func TestReadsNeverCostTheEntryOfTheirCall(t *testing.T) {
	for name, before := range map[string]func(ctx context.Context){
		"slow reads":        func(ctx context.Context) { _ = audit.Step(ctx, "wsp_reads", core.AuditCall, spend(2*time.Second)) },
		"stalled reads":     func(ctx context.Context) { _ = audit.Step(ctx, "wsp_reads", core.AuditCall, spend(0)) },
		"stalled refusals":  func(ctx context.Context) { _ = audit.Refused(ctx, "wsp_reads", core.AuditRefusal, spend(0)) },
		"other late writes": func(ctx context.Context) { out, end := audit.Outlive(ctx); defer end(); <-out.Done() },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := audit.OneLimit(context.Background())
				start := time.Now()
				for range 50 {
					before(ctx)
				}
				if took := time.Since(start); took > audit.DetachedTimeout {
					t.Errorf("they took %v", took)
				}
				if err := audit.Ran(ctx, "wsp_reads", core.AuditCall, spend(2*time.Second)); err != nil {
					t.Errorf("the entry of the call: %v", err)
				}
			})
		})
	}
}

// What a request does between its entries doesn't count towards their limit.
func TestOnlyWritesUseTheLimit(t *testing.T) {
	const limit = 500 * time.Millisecond
	d := audit.NewDetacher(limit, 10, slog.New(slog.DiscardHandler))
	ctx := audit.OneLimit(context.Background())
	for range 3 {
		if err := d.Ran(ctx, "wsp_t", core.AuditCall, func(ctx context.Context) error { return ctx.Err() }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(limit / 2)
	}
}
