package tunnelhub_test

import (
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

type refusalLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *refusalLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// lines are the log's lines about refused brokers.
func (l *refusalLog) lines() (out []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(s, "broker refused") {
			out = append(out, s)
		}
	}
	return out
}

// Without it a refused broker is only "not connected" at the gateway, and the reason is in a log on another host. A broker
// tries again every few seconds: a line for each attempt would bury the log.
func TestARefusedBrokerIsNamedOncePerReason(t *testing.T) {
	log, sink := &refusalLog{}, newRecordSink()
	sink.reported = make(chan struct{}, 1)
	w := newWorld(t, func(c *tunnelhub.Config) { c.Log, c.State = slog.New(slog.NewTextHandler(log, nil)), sink })
	b, other := newBroker(t), newBroker(t)
	w.join(b)
	w.join(other)
	w.q(func(q *store.Queries) error { return q.BrokerRename(w.ctx, "cellar", string(w.wsp), string(b.id)) })

	attempt := func(h *brokerv1.Hello) {
		t.Helper()
		s := w.client(b.tlsCert()).Connect(w.ctx)
		defer func() { _ = s.CloseRequest(); _ = s.CloseResponse() }()
		h.BrokerId = string(b.id)
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: h}}); err != nil {
			t.Fatal(err)
		}
		if _, err := receive(t, s, "the refusal"); err == nil {
			t.Fatal("not refused")
		}
	}
	// The broker hears of its refusal just before or after the log does.
	want := func(lines int, reason string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); len(log.lines()) < lines && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		got := log.lines()
		if len(got) != lines {
			t.Fatalf("%d lines, want %d:\n%s", len(got), lines, strings.Join(got, "\n"))
		}
		if last := got[len(got)-1]; !strings.Contains(last, "name=cellar") || !strings.Contains(last, string(b.id)) || !strings.Contains(last, reason) {
			t.Errorf("%s\nlacks the name, the id or %q", last, reason)
		}
	}
	refused := func(want string) {
		t.Helper()
		if got := w.hub.Refused(w.wsp, b.id); !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Errorf("refused for %q, want %q", got, want)
		}
	}
	noRun, noVersion := func() *brokerv1.Hello { return &brokerv1.Hello{ProtocolVersions: []uint32{1}} }, func() *brokerv1.Hello { return &brokerv1.Hello{Run: "run_a"} }

	refused("")
	attempt(noRun())
	want(1, "it names no run in its hello")
	refused("it names no run in its hello")
	attempt(noVersion())
	want(2, "no common protocol version")
	refused("no common protocol version")
	attempt(noRun()) // both reasons are in the log already
	attempt(noVersion())
	attempt(noRun())
	refused("it names no run in its hello")
	want(2, "no common protocol version")
	if got := w.hub.Refused(w.wsp, other.id); got != "" {
		t.Errorf("another broker is refused for %q", got)
	}
	if got := w.hub.Refused(core.WorkspaceID("wsp_other"), b.id); got != "" {
		t.Errorf("another workspace reads %q", got)
	}

	// Connected, it isn't refused; its first report shows that it isn't too old, and a later refusal is news.
	r := &recordBroker{world: w, b: b, s: w.session(b)}
	refused("")
	r.report("con_a", "x")
	reported(t, sink.reported)
	w.hub.Disconnect(w.wsp, b.id)
	refused("")
	attempt(noRun())
	want(3, "it names no run in its hello")
}

// A broker that was updated has connected and reported, and only then is an attempt it began before the update refused.
func TestALateRefusalOfAnOldAttemptDoesntCount(t *testing.T) {
	log, sink := &refusalLog{}, newRecordSink()
	sink.reported = make(chan struct{}, 1)
	w := newWorld(t, func(c *tunnelhub.Config) { c.Log, c.State = slog.New(slog.NewTextHandler(log, nil)), sink })
	b := newBroker(t)
	w.join(b)

	old := w.client(b.tlsCert()).Connect(w.ctx)
	defer func() { _ = old.CloseRequest(); _ = old.CloseResponse() }()
	before := w.hub.Attempts()
	if err := old.Send(nil); err != nil { // opens the stream, without a Hello
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); w.hub.Attempts() == before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the old attempt doesn't begin")
		}
	}
	r := &recordBroker{world: w, b: b, s: w.session(b)}
	r.report("con_a", "x")
	reported(t, sink.reported)

	if err := old.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(b.id), ProtocolVersions: []uint32{1}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := receive(t, old, "the refusal"); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("%v, want a refusal", err)
	}
	w.hub.Disconnect(w.wsp, b.id)
	for end := time.Now().Add(10 * time.Second); len(w.hub.Connected(w.wsp)) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still connected")
		}
	}
	if got := w.hub.Refused(w.wsp, b.id); got != "" {
		t.Errorf("the accepted broker is refused for %q", got)
	}
	if got := log.lines(); len(got) != 0 {
		t.Errorf("logged:\n%s", strings.Join(got, "\n"))
	}
}

func reported(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("the report doesn't count")
	}
}
