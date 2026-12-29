package apps

// Nothing is lost and nothing is duplicated beyond at-least-once when the
// gateway or the broker is killed between a batch and its ack, when the broker restarts with an ack lost and new items
// waiting, or when the consumer (pull or SSE) is killed between delivery and ack; overflow is reported as one gap
// (23 Batches over the tunnel, The queue, Pull and long-poll, Server-sent events).
//
// The source is telegram's long-poll stream (an offset cursor: the broker holds at most one unacked batch and
// confirms at the service only after the gateway's ack), so a lost ack is the hardest case: the service deletes
// what an offset confirms. "Between a batch and its ack" is made exact by stalling the gateway's batch transaction on
// a lock of the event queue table: the gateway has the batch and hasn't committed or acked it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// faultChat is the fake's basic group the bot is in; Alice writes there.
const faultChat = fakes.TelegramGroup

var markerSeq atomic.Int64

// sendTelegram scripts n messages from Alice in faultChat, now, and returns their markers.
func (r *rig) sendTelegram(prefix string, n int) []string {
	r.t.Helper()
	return r.sendTelegramTo(faultChat, prefix, n)
}

// sendTelegramTo scripts n messages from Alice in a chat, now, and returns their markers.
func (r *rig) sendTelegramTo(chat int64, prefix string, n int) []string {
	r.t.Helper()
	sc := r.s.Fakes.Telegram.Script
	now := sc.Clock().Now()
	ms := make([]string, 0, n)
	chs := make([]fakes.Change, 0, n)
	for range n {
		m := fmt.Sprintf("%s-%06d", prefix, markerSeq.Add(1))
		ms = append(ms, m)
		chs = append(chs, fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: strconv.FormatInt(chat, 10), ID: m,
			Data: map[string]any{"text": "app item " + m, "from": fakes.TelegramAlice}})
	}
	sc.At(chs...)
	return ms
}

// checkArrived fails unless every marker arrived, each always under one event id (a duplicate is a redelivery of
// the same event, never a new one), and reports how many redeliveries there were.
func checkArrived(t *testing.T, evs []event, ms []string) int {
	t.Helper()
	dups := 0
	for _, m := range ms {
		got := marked(evs, m)
		if len(got) == 0 {
			t.Errorf("%s: lost", m)
			continue
		}
		for _, e := range got[1:] {
			if e.ID != got[0].ID {
				t.Errorf("%s arrived as two events, %s and %s", m, got[0].ID, e.ID)
			}
		}
		dups += len(got) - 1
	}
	return dups
}

// allMarked reports whether every marker is in evs.
func allMarked(ms []string) func([]event) bool {
	return func(evs []event) bool {
		for _, m := range ms {
			if len(marked(evs, m)) == 0 {
				return false
			}
		}
		return true
	}
}

func TestFaults(t *testing.T) {
	t.Parallel()
	r := newRig(t, rigOptions{fakeClock: true})

	t.Run("the release broker has no watch clock or rate group hook", func(t *testing.T) {
		// The broker as built by default (and so by the release build, which sets no build tags) doesn't contain
		// the hook; the e2e build does.
		def := filepath.Join(t.TempDir(), "kelso-broker")
		cmd := exec.CommandContext(r.ctx, "go", "build", "-o", def, "./cmd/kelso-broker") //nolint:gosec // G204: fixed arguments
		cmd.Dir = filepath.Join(repoRoot, "broker")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		for _, c := range []struct {
			bin  string
			want bool
		}{{def, false}, {bins.Broker, true}} {
			b, err := os.ReadFile(c.bin)
			if err != nil {
				t.Fatal(err)
			}
			for _, hook := range []string{watchClockEnv, rateGroupsEnv} {
				if got := bytes.Contains(b, []byte(hook)); got != c.want {
					t.Errorf("%s contains %q: %v, want %v", c.bin, hook, got, c.want)
				}
			}
		}
	})

	t.Run("the gateway's probes answer", func(t *testing.T) {
		// stack.RestartGateway waits on /readyz; it must be the probe, not a web admin page.
		hc := stack.NewHTTPClient(r.s.CA.Pool, nil, nil)
		for _, path := range []string{"/healthz", "/readyz"} {
			res, err := hc.Get(r.s.Origin + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
			_ = res.Body.Close()
			var h struct {
				Status string `json:"status"`
			}
			if res.StatusCode != http.StatusOK || json.Unmarshal(b, &h) != nil || h.Status == "" {
				t.Errorf("GET %s: %d %q, want 200 and a status", path, res.StatusCode, b)
			}
		}
	})

	sub := r.subscription("faults")
	w := r.watch("telegram", "telegram.update.received", map[string]any{"chat_id": faultChat}, []string{"message.created"}, sub)
	if w.Status != "active" {
		t.Fatalf("watch %+v", w)
	}
	c := &collector{r: r, sub: sub}
	warm := r.sendTelegram("warm", 1)
	c.drainUntil(2*time.Minute, nil, allMarked(warm))

	t.Run("gateway killed between batch and ack", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		st := r.stallIntake()
		defer st.release()
		ms := r.sendTelegram("gw", 5)
		pids := st.waitBlocked(time.Minute)
		kill(t, r.s.Gateway)
		r.terminate(pids) // the dead gateway's transaction can't commit once the lock goes
		st.release()
		ms = append(ms, r.sendTelegram("gw-down", 3)...) // the service has more while the gateway is down
		if err := r.s.RestartGateway(); err != nil {
			r.dbDiag()
			hc := stack.NewHTTPClient(r.s.CA.Pool, nil, nil)
			for _, path := range []string{"/healthz", "/readyz", "/.well-known/kelso"} {
				res, gerr := hc.Get(r.s.Origin + path)
				if gerr != nil {
					t.Logf("%s: %v", path, gerr)
					continue
				}
				b, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()
				t.Logf("%s: %d %s", path, res.StatusCode, b)
			}
			t.Logf("gateway output:\n%s", r.s.Gateway.Out.String())
			t.Fatal(err)
		}
		r.env.Advance(61 * time.Second) // past the broker's re-send interval, should it wait for one
		c.drainUntil(3*time.Minute, nil, allMarked(ms))
		if d := checkArrived(t, c.settle(), ms); d > 0 {
			t.Errorf("%d redeliveries after the gateway died before committing: the batch was never queued, so none were expected", d)
		}
	})

	// The broker killed between a batch and its ack, both ways the gateway's batch can end: rolled back (the
	// gateway still held it uncommitted) and committed (its ack never reached the broker). Each is forced, not left
	// to timing, and in each the queue keeps one copy of every event: the consumer reads only after the restarted
	// broker re-sent what it never saw acked.
	t.Run("broker killed between batch and ack, the batch rolled back", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		before := len(c.events)
		st := r.stallIntake()
		defer st.release()
		ms := r.sendTelegram("brk", 5)
		pids := st.waitBlocked(time.Minute)
		base := r.queued(sub)
		kill(t, r.s.Broker.Run)
		r.terminate(pids) // the batch's transaction ends uncommitted, whatever the gateway does with the session
		st.release()
		time.Sleep(time.Second)
		if n := r.queued(sub); n != base {
			t.Fatalf("the rolled-back batch queued %d events", n-base)
		}
		ms = append(ms, r.sendTelegram("brk-down", 2)...)
		if err := r.s.RestartBroker(); err != nil {
			t.Fatal(err)
		}
		c.drainUntil(3*time.Minute, nil, allMarked(ms))
		// Nothing was queued or confirmed at the service, so the restarted broker sends each event once: a
		// broker that confirmed its offset before the gateway's ack would lose the batch here.
		if d := checkArrived(t, c.settle()[before:], ms); d > 0 {
			t.Errorf("%d duplicates after a rolled-back batch", d)
		}
	})

	t.Run("broker killed between batch and ack, the batch committed", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		before := len(c.events)
		ms, base := r.commitWhileFrozen(t, c, sub, "brkc")
		batches := r.batches(sub)
		t.Logf("the frozen broker's batch queued %d of the %d events", r.queued(sub)-base, len(ms))
		if err := r.s.RestartBroker(); err != nil {
			t.Fatal(err)
		}
		// Nobody reads until the restarted broker's first batch, its re-poll from the uncommitted offset under a new
		// epoch, was accepted. The queue's size alone doesn't say so: when the frozen broker's batch held all five, it
		// is already base+5 before the re-send, and reading then would ack the committed copies first (a re-send
		// after an ack is an allowed duplicate, not the dedupe this case checks).
		r.waitBatchAccepted(sub, batches)
		r.waitQueued(sub, base+len(ms))
		// The re-send overlapped events still queued, so the per-event-id dedupe kept one copy of each.
		if n := r.queued(sub); n != base+len(ms) {
			t.Errorf("queued %d after the re-send, want %d: the dedupe of still-queued events kept a second copy", n,
				base+len(ms))
		}
		c.drainUntil(3*time.Minute, nil, allMarked(ms))
		if d := checkArrived(t, c.settle()[before:], ms); d > 0 {
			t.Errorf("%d duplicates although the re-sent events were still queued", d)
		}
	})

	t.Run("broker restarts with an ack lost and new items waiting", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		before := len(c.events)
		ms, base := r.commitWhileFrozen(t, c, sub, "lost")
		ms = append(ms, r.sendTelegram("lost-new", 4)...) // new items wait at the service
		if err := r.s.RestartBroker(); err != nil {
			t.Fatal(err)
		}
		// Nobody reads until the restarted broker has re-sent the committed events (its offset still points before
		// them, so they come first) and sent the rest: the five and the four, each queued once. Reading earlier
		// would ack the committed copies before the re-send, and a re-send after the ack is an allowed duplicate.
		r.waitQueued(sub, base+len(ms))
		c.drainUntil(3*time.Minute, nil, allMarked(ms))
		// The queue still held the committed events unacked when the broker re-sent them under its new epoch, so the
		// per-event-id dedupe keeps one copy.
		if d := checkArrived(t, c.settle()[before:], ms); d > 0 {
			t.Errorf("%d duplicates although the re-sent events were still queued", d)
		}
	})

	t.Run("pull consumer killed between delivery and ack", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		// A consumer that read events and died before acking gets them again, under the same ids.
		ms := r.sendTelegram("pull", 3)
		var first []event
		if err := stack.WaitFor("the events", 2*time.Minute, func() (bool, error) {
			evs, _, _, err := r.poll(sub, "", 500, 2)
			first = evs
			return err == nil && allMarked(ms)(evs), err
		}); err != nil {
			t.Fatal(err)
		}
		again, cur, _, err := r.poll(sub, "", 500, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			a, b := marked(first, m), marked(again, m)
			if len(a) != 1 || len(b) != 1 || a[0].ID != b[0].ID {
				t.Errorf("%s: delivered as %v, redelivered as %v", m, ids(a), ids(b))
			}
		}
		r.ack(sub, cur)
		rest, _, _, err := r.poll(sub, "", 500, 1)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(marked(rest, "pull-")); n > 0 {
			t.Errorf("%d acked events delivered again", n)
		}

		// A consumer killed while its long-poll waits: the event that arrives meanwhile is not lost.
		ctx, cancel := context.WithCancel(r.ctx)
		errc := make(chan error, 1)
		go func() {
			errc <- r.app.Do(ctx, http.MethodGet, "/v1/subscriptions/"+url.PathEscape(sub)+"/events?wait=30", nil, nil, nil)
		}()
		time.Sleep(300 * time.Millisecond)
		cancel()
		if err := <-errc; err == nil {
			t.Error("a cancelled long-poll answered")
		}
		late := r.sendTelegram("pull-late", 1)
		evs := c.drainUntil(2*time.Minute, nil, allMarked(late))
		checkArrived(t, evs, late)
	})

	t.Run("SSE consumer killed between delivery and ack", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		ms := r.sendTelegram("sse", 3)
		got := r.readStream(t, sub, "", false, len(ms), "sse-")
		if !allMarked(ms)(got.events) {
			t.Fatalf("stream gave %v", ids(got.events))
		}
		// Resuming after the last received event (Last-Event-ID) is not acking: nothing is redelivered on the
		// resumed stream, and the next event is the new one.
		next := r.sendTelegram("sse-next", 1)
		resumed := r.readStream(t, sub, got.cursors[len(got.cursors)-1], false, 1, "sse-")
		if len(marked(resumed.events, next[0])) != 1 || len(resumed.events) != 1 {
			t.Fatalf("the resumed stream gave %v, want only %s", ids(resumed.events), next[0])
		}
		// A consumer that crashed (a stream opened without Last-Event-ID) gets every unacked event again, under
		// the same ids.
		all := append(append([]string{}, ms...), next...)
		re := r.readStream(t, sub, "", false, len(all), "sse-")
		for _, m := range all {
			a, b := marked(append(got.events, resumed.events...), m), marked(re.events, m)
			if len(a) != 1 || len(b) != 1 || a[0].ID != b[0].ID {
				t.Errorf("%s: delivered as %v, redelivered as %v", m, ids(a), ids(b))
			}
		}
		// ack=on_resume acks up to Last-Event-ID when the stream is opened again.
		r.readStream(t, sub, re.cursors[len(re.cursors)-1], true, 0, "")
		rest, _, _, err := r.poll(sub, "", 500, 1)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(marked(rest, "sse-")); n > 0 {
			t.Errorf("%d events delivered again after ack=on_resume", n)
		}
	})

	t.Run("a broker restart after acked batches re-sends nothing", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		// The gateway acked these batches to the broker (they are queued, so committed) before the restart: the
		// restarted broker resumes after them and sends none again. The consumer hasn't acked them, which doesn't
		// matter to the broker. (The queue's dedupe of a re-send is the committed and lost-ack cases above.)
		before := len(c.events)
		ms := r.sendTelegram("epoch", 4)
		if err := stack.WaitFor("the events to be queued", 2*time.Minute, func() (bool, error) {
			return r.queued(sub) >= len(ms), nil
		}); err != nil {
			t.Fatal(err)
		}
		// Queued proves the gateway committed and acked; the broker stores the offset only once it reads the acks,
		// and Telegram learns it from the next getUpdates. Restarting before that re-reads the answer: an ack lost,
		// the at-least-once case above, not this one.
		if err := stack.WaitFor("the updates confirmed to the service", 2*time.Minute, func() (bool, error) {
			return len(r.s.Fakes.Telegram.Pending()) == 0, nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := r.s.RestartBroker(); err != nil {
			t.Fatal(err)
		}
		r.env.Advance(2 * time.Minute) // past the broker's re-send interval
		more := r.sendTelegram("epoch-after", 1)
		c.drainUntil(2*time.Minute, nil, allMarked(append(ms, more...)))
		if d := checkArrived(t, c.settle()[before:], append(ms, more...)); d > 0 {
			t.Errorf("%d events sent again after a restart that followed their batches' acks", d)
		}
	})

	t.Run("a watch on a private chat delivers its messages", func(t *testing.T) {
		r := r.as(t)
		c.r = r
		// A private chat's id is the user's, a positive number; the source's canonical arguments come back from
		// dCBOR as an unsigned integer (fixed: connectors/telegram's chatArg takes it). The watch is a second chat
		// of a bot that already streams, and its messages are sent right after the watch is created.
		psub := r.subscription("private")
		r.watch("telegram", "telegram.update.received", map[string]any{"chat_id": fakes.TelegramAlice},
			[]string{"message.created"}, psub)
		ms := r.sendTelegramTo(fakes.TelegramAlice, "private", 2)
		pc := &collector{r: r, sub: psub}
		pc.drainUntil(time.Minute, nil, allMarked(ms))
		if d := checkArrived(t, pc.settle(), ms); d > 0 {
			t.Errorf("%d duplicates", d)
		}
	})

	// After every scenario, over the whole history: a settle window past the re-send interval, then every marker
	// the collector received must have one event id. The same id again (after an ack) is at-least-once; a new id is
	// always an error, whichever scenario's marker it is.
	t.Run("no marker arrived under two event ids", func(t *testing.T) {
		c.r = r.as(t)
		byMarker := map[string]map[string]int{}
		for _, e := range c.settle() {
			for _, m := range markerRE.FindAllString(string(e.Raw), -1) {
				if byMarker[m] == nil {
					byMarker[m] = map[string]int{}
				}
				byMarker[m][e.ID]++
			}
		}
		again := 0
		for m, ids := range byMarker {
			if len(ids) > 1 {
				t.Errorf("%s arrived under %d event ids: %v", m, len(ids), ids)
			}
			for _, n := range ids {
				again += n - 1
			}
		}
		t.Logf("%d markers, %d deliveries again under the same id", len(byMarker), again)
	})
}

// markerRE matches the markers sendTelegram writes ("app item <prefix>-<six digits>").
var markerRE = regexp.MustCompile(`app item ([a-z0-9-]+-[0-9]{6})`)

// commitWhileFrozen makes the gateway commit a batch whose ack the broker never reads: it stalls the intake,
// scripts five messages, freezes the broker (SIGSTOP), lets the gateway commit and send its ack into the frozen
// broker's socket, and kills the broker. The broker's offset is then not committed and the service still holds the
// updates. The gateway runs the intake on the tunnel session, so when it ends the session first (a slow machine)
// the batch rolls back instead: then nothing was acked, the broker is restarted, those messages must still arrive,
// and it tries again (three times). It returns the markers of the committed attempt and the queue's size before
// its batch; the broker is left dead.
func (r *rig) commitWhileFrozen(t *testing.T, c *collector, sub, prefix string) ([]string, int) {
	t.Helper()
	for attempt := 1; attempt <= 3; attempt++ {
		st := r.stallIntake()
		defer st.release() // on a failure (release is idempotent)
		sent := r.sendTelegram(fmt.Sprintf("%s%d", prefix, attempt), 5)
		st.waitBlocked(time.Minute)
		base := r.queued(sub)
		stopProc(t, r.s.Broker.Run)
		st.release()
		// The stalled batch may hold only the first of the five (the long poll answers with what it has); the
		// batch is one transaction, so any new row means it committed.
		err := stack.WaitFor("the gateway to commit the batch", 30*time.Second, func() (bool, error) {
			return r.queued(sub) > base, nil
		})
		kill(t, r.s.Broker.Run)
		if err == nil {
			return sent, base
		}
		t.Logf("attempt %d: the gateway ended the frozen broker's session before committing; again", attempt)
		if err := r.s.RestartBroker(); err != nil {
			t.Fatal(err)
		}
		c.drainUntil(3*time.Minute, nil, allMarked(sent))
	}
	if err := r.s.RestartBroker(); err != nil {
		t.Fatal(err)
	}
	t.Fatal("the gateway never committed a batch while the broker was frozen (3 attempts)")
	return nil, 0
}

// waitQueued waits until the subscription holds n events: the restarted broker has re-sent what it never saw
// acked (its offset points before it, so it comes first) and sent the rest. Nobody reads before that: reading would
// ack the committed copies before the re-send, and a re-send after an ack is an allowed duplicate, not the dedupe
// these cases check.
func (r *rig) waitQueued(sub string, n int) {
	r.t.Helper()
	if err := stack.WaitFor("the re-sent and new events to be queued", 2*time.Minute, func() (bool, error) {
		return r.queued(sub) >= n, nil
	}); err != nil {
		r.t.Fatalf("%v (queued %d, want %d)", err, r.queued(sub), n)
	}
}

// stopProc freezes a process (SIGSTOP): its sockets stay open and unread.
func stopProc(t *testing.T, p *stack.Proc) {
	t.Helper()
	if err := p.Cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("stop %s: %v", p.Name, err)
	}
}

func ids(evs []event) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.ID)
	}
	return out
}

// streamRead is what a stream gave.
type streamRead struct {
	events  []event
	cursors []string
}

// readStream opens the subscription's SSE stream and reads n events whose JSON contains prefix (others are
// skipped), then closes it: the consumer dies without acking. With n = 0 it only opens and closes the stream.
func (r *rig) readStream(t *testing.T, sub, lastEventID string, ackOnResume bool, n int, prefix string) streamRead {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Minute)
	defer cancel()
	s, err := r.app.Stream(ctx, sub, lastEventID, ackOnResume)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	defer func() { _ = s.Close() }()
	var out streamRead
	for len(out.events) < n {
		ev, err := s.Next()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				t.Fatalf("stream ended after %d of %d events: %v", len(out.events), n, err)
			}
			t.Fatal(err)
		}
		if ev.Event != "" && ev.Event != "event" { // deliveries are "event: event" frames
			t.Fatalf("stream event %q: %s", ev.Event, ev.Data)
		}
		var e struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(ev.Data), &e); err != nil {
			t.Fatalf("stream data: %v", err)
		}
		if !strings.Contains(ev.Data, prefix) {
			continue
		}
		out.events = append(out.events, event{ID: e.ID, Type: e.Type, Raw: json.RawMessage(ev.Data)})
		out.cursors = append(out.cursors, ev.ID)
	}
	return out
}
