package watch

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

var t0 = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

func TestPollRate(t *testing.T) {
	m := manifest.Manifest{RateGroups: map[string]manifest.RateGroup{
		"rest":  {RPS: 2, PollShare: 0.25},
		"wide":  {RPS: 100},
		"norps": {},
		"own":   {RPS: 5, CeilingRate: true},
	}}
	for _, tc := range []struct {
		group string
		ceil  float64
		want  float64
	}{
		{"rest", 10, 0.5}, // the group's rate, its share
		{"rest", 1, 0.25}, // the ceiling's rate when lower
		{"wide", 10, 10 * manifest.DefaultPollShare}, // the default share
		{"norps", 4, 4 * manifest.DefaultPollShare},  // a group without a rate
		{"absent", 6, 6 * manifest.DefaultPollShare}, // no such group
		{"wide", 0, 100 * manifest.DefaultPollShare}, // a ceiling without a rate
		{"own", 40, 40 * manifest.DefaultPollShare},  // ceiling_rate: the ceiling's rate, above the group's
		{"own", 0, 5 * manifest.DefaultPollShare},    // ceiling_rate without a ceiling rate: the group's
	} {
		if got := pollRate(m, tc.group, brokerlocal.Rate{RPS: uint(tc.ceil)}); got != tc.want {
			t.Errorf("%s/%v: %v, want %v", tc.group, tc.ceil, got, tc.want)
		}
	}
}

func TestBucket(t *testing.T) {
	var b bucket
	b.refill(t0, 1, 2)
	if ok, _ := b.take(2); !ok {
		t.Fatal("a new bucket starts full")
	}
	ok, wait := b.take(1)
	if ok || wait != time.Second {
		t.Fatalf("empty bucket: %v %v", ok, wait)
	}
	b.refill(t0.Add(500*time.Millisecond), 1, 2)
	if ok, wait := b.take(1); ok || wait != 500*time.Millisecond {
		t.Fatalf("half a token: %v %v", ok, wait)
	}
	b.refill(t0.Add(time.Hour), 1, 2)
	if b.tokens != 2 {
		t.Fatalf("tokens %v, want the burst", b.tokens)
	}
	b.debit(5)
	b.refill(t0.Add(time.Hour+time.Second), 1, 2)
	if ok, wait := b.take(1); ok || wait != 3*time.Second {
		t.Fatalf("after a debit: %v %v", ok, wait)
	}
	var z bucket
	z.refill(t0, 0, 1)
	z.take(1)
	if ok, wait := z.take(1); ok || wait != time.Hour {
		t.Fatalf("no rate: %v %v", ok, wait)
	}
}

// gitlabHints are the GitLab manifest's watch hints.
var gitlabHints = []string{"RateLimit-Remaining", "RateLimit-Reset"}

func TestHintDelay(t *testing.T) {
	for _, tc := range []struct {
		name   string
		h      http.Header
		extra  []string
		want   time.Duration
		reason string
	}{
		{"none", http.Header{}, nil, 0, ""},
		{"retry-after seconds", http.Header{"Retry-After": {"120"}}, nil, 2 * time.Minute, "retry_after"},
		{"retry-after date", http.Header{"Retry-After": {t0.Add(time.Minute).Format(http.TimeFormat)}}, nil, time.Minute, "retry_after"},
		{"retry-after past", http.Header{"Retry-After": {t0.Add(-time.Minute).Format(http.TimeFormat)}}, nil, 0, ""},
		{"retry-after junk", http.Header{"Retry-After": {"soon"}}, nil, 0, ""},
		{"retry-after negative", http.Header{"Retry-After": {"-5"}}, nil, 0, ""},
		{"retry-after huge", http.Header{"Retry-After": {"99999999999999999"}}, nil, MaxHint, "retry_after"},
		{"retry-after overflow", http.Header{"Retry-After": {"99999999999999999999"}}, nil, 0, ""},
		{"retry-after capped", http.Header{"Retry-After": {"999999999"}}, nil, MaxHint, "retry_after"},
		{"rate limit reset delta", http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"30"}}, nil, 30 * time.Second, "rate_limit"},
		{"rate limit reset unix", http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"1768469460"}}, nil, 60 * time.Second, "rate_limit"},
		{"rate limit left", http.Header{"X-Ratelimit-Remaining": {"3"}, "X-Ratelimit-Reset": {"30"}}, nil, 0, ""},
		{"poll interval", http.Header{"X-Poll-Interval": {"60"}}, nil, time.Minute, "poll_interval"},
		{"manifest hint", http.Header{"X-Sample-Wait": {"90"}}, []string{"X-Sample-Wait"}, 90 * time.Second, "poll_interval"},
		{"unlisted hint", http.Header{"X-Sample-Wait": {"90"}}, nil, 0, ""},
		{"rate limit reset ms", http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"1768469460000"}}, nil, 60 * time.Second, "rate_limit"},
		// GitLab's hints (regression: every hint was seconds to wait, so a remaining of 1999 parked the source).
		{"gitlab remaining left", http.Header{"Ratelimit-Remaining": {"1999"}, "Ratelimit-Reset": {"1768469460"}, "Ratelimit-Limit": {"2000"}},
			gitlabHints, 0, ""},
		{"gitlab exhausted", http.Header{"Ratelimit-Remaining": {"0"}, "Ratelimit-Reset": {"1768469460"}}, gitlabHints, time.Minute, "rate_limit"},
		{"gitlab reset alone", http.Header{"Ratelimit-Reset": {"1768469460"}}, gitlabHints, 0, ""},
		{"gitlab reset past", http.Header{"Ratelimit-Remaining": {"0"}, "Ratelimit-Reset": {"1768469000"}}, gitlabHints, 0, ""},
		{"manifest limit", http.Header{"Ratelimit-Limit": {"2000"}}, []string{"RateLimit-Limit"}, 0, ""},
		{"manifest pair other prefix", http.Header{"X-Sample-Remaining": {"0"}, "Ratelimit-Reset": {"30"}}, gitlabHints, 0, ""},
		{"longest wins", http.Header{"Retry-After": {"10"}, "X-Poll-Interval": {"60"}}, nil, time.Minute, "poll_interval"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, why := hintDelay(tc.h, tc.extra, t0)
			if d != tc.want || why != tc.reason {
				t.Fatalf("%v %q, want %v %q", d, why, tc.want, tc.reason)
			}
		})
	}
}

func FuzzHintDelay(f *testing.F) {
	f.Add("120", "0", "1768469460", "60")
	f.Add("Wed, 21 Oct 2015 07:28:00 GMT", "", "", "")
	f.Add("-1", "0", "-1", "x")
	f.Fuzz(func(t *testing.T, ra, rem, reset, pi string) {
		h := http.Header{"Retry-After": {ra}, "X-Ratelimit-Remaining": {rem}, "X-Ratelimit-Reset": {reset},
			"X-Poll-Interval": {pi}}
		d, why := hintDelay(h, nil, t0)
		if d < 0 || d > MaxHint || (d > 0) != (why != "") {
			t.Fatalf("%v %q", d, why)
		}
	})
}

func FuzzDecodeArgs(f *testing.F) {
	f.Add([]byte{0xa1, 0x61, 'p', 0x61, 'x'})
	f.Add([]byte{0xa0})
	f.Add([]byte{0x80})
	f.Add([]byte{0xbf, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := DecodeArgs(b)
		if err == nil && m == nil {
			t.Fatal("nil map without an error")
		}
	})
}

// sink records frames for the emitter and summaries tests.
type sink struct {
	mu      sync.Mutex
	fail    bool
	batches []*brokerv1.WatchBatch
	sums    []*brokerv1.PollSummary
}

func (s *sink) SendWatchBatch(b *brokerv1.WatchBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return ErrNoSession
	}
	s.batches = append(s.batches, b)
	return nil
}

func (s *sink) SendPollSummary(p *brokerv1.PollSummary) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return ErrNoSession
	}
	s.sums = append(s.sums, p)
	return nil
}

func (s *sink) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.batches)
}

type commits struct {
	mu   sync.Mutex
	fail bool
	got  []string
}

func (c *commits) commit(id string, _ uint64, cursor []byte, rejected bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("store down")
	}
	g := id + ":" + string(cursor)
	if rejected {
		g += "!"
	}
	c.got = append(c.got, g)
	return nil
}

func (c *commits) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.got...)
}

func batch(c string) Batch { return Batch{Pages: [][]byte{[]byte(`[]`)}, CursorAfter: []byte(c)} }

func TestEmitterCommitsInOrder(t *testing.T) {
	clk := clock.NewFake(t0)
	var c commits
	e := NewEmitter(7, clk, c.commit, nil)
	var s sink
	e.Connected(&s)
	ctx := context.Background()
	var tk []Ticket
	for _, cur := range []string{"a", "b", "c"} {
		x, err := e.Emit(ctx, "src_1", batch(cur))
		if err != nil {
			t.Fatal(err)
		}
		tk = append(tk, x)
	}
	if tk[2].Seq() != 3 || tk[2].Epoch() != 7 || s.n() != 3 {
		t.Fatalf("seq %d epoch %d sent %d", tk[2].Seq(), tk[2].Epoch(), s.n())
	}
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 2, Epoch: 7})
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 1, Epoch: 6}) // another epoch
	e.Ack(&brokerv1.WatchAck{SourceId: "src_2", Seq: 1, Epoch: 7}) // another source
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 9, Epoch: 7}) // no such seq
	e.Ack(nil)
	if got := c.list(); len(got) != 0 {
		t.Fatalf("committed %v before batch 1's ack", got)
	}
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 1, Epoch: 7})
	if got := c.list(); len(got) != 2 || got[0] != "src_1:a" || got[1] != "src_1:b" {
		t.Fatalf("committed %v", got)
	}
	select {
	case <-tk[1].Committed():
	default:
		t.Fatal("ticket 2 not closed")
	}
	if e.Unacked("src_1") != 1 {
		t.Fatalf("unacked %d", e.Unacked("src_1"))
	}
	// A rejected ack commits and marks the next batch gap.
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 3, Epoch: 7, Rejected: true, Reason: "too_large"})
	if got := c.list(); len(got) != 3 || got[2] != "src_1:c!" {
		t.Fatalf("committed %v", got)
	}
	if _, err := e.Emit(ctx, "src_1", batch("d")); err != nil {
		t.Fatal(err)
	}
	if b := s.batches[len(s.batches)-1]; !b.GetGap() || b.GetSeq() != 4 {
		t.Fatalf("after a rejection: seq %d gap %v", b.GetSeq(), b.GetGap())
	}
	if h, _ := watchwire.BatchHash([]byte("d"), [][]byte{[]byte(`[]`)}, true); string(h[:]) != string(s.batches[3].GetBatchHash()) {
		t.Fatal("batch hash doesn't cover the gap")
	}
}

func TestEmitterResendAndWindow(t *testing.T) {
	clk := clock.NewFake(t0)
	var c commits
	e := NewEmitter(1, clk, c.commit, nil)
	ctx := context.Background()
	// No session: batches wait, and go out on the next one.
	for _, cur := range []string{"a", "b", "c", "d"} {
		if _, err := e.Emit(ctx, "src_1", batch(cur)); err != nil {
			t.Fatal(err)
		}
	}
	if !e.Resend().IsZero() {
		t.Fatal("re-send time without a session")
	}
	// The window is full: the fifth Emit waits.
	done := make(chan error, 1)
	go func() {
		_, err := e.Emit(ctx, "src_1", batch("e"))
		done <- err
	}()
	var s sink
	e.Connected(&s)
	if s.n() != 4 {
		t.Fatalf("sent %d on connect", s.n())
	}
	select {
	case err := <-done:
		t.Fatalf("Emit didn't wait for space: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	if at := e.Resend(); !at.Equal(t0.Add(AckTimeout)) {
		t.Fatalf("re-send at %v", at)
	}
	clk.Advance(AckTimeout)
	e.Resend()
	if s.n() != 8 {
		t.Fatalf("sent %d after the ack timeout", s.n())
	}
	for i := range 4 {
		if s.batches[i].GetSeq() != s.batches[i+4].GetSeq() || string(s.batches[i].GetBatchHash()) != string(s.batches[i+4].GetBatchHash()) {
			t.Fatal("a re-send differs")
		}
	}
	// A failed commit keeps the batch at the head until Retry.
	c.mu.Lock()
	c.fail = true
	c.mu.Unlock()
	e.Ack(&brokerv1.WatchAck{SourceId: "src_1", Seq: 1, Epoch: 1})
	if e.Unacked("src_1") != 4 {
		t.Fatal("a batch left the window without a commit")
	}
	c.mu.Lock()
	c.fail = false
	c.mu.Unlock()
	e.Retry()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := c.list(); len(got) != 1 || got[0] != "src_1:a" {
		t.Fatalf("committed %v", got)
	}
	// The window is full again (b, c, d, e). Remove drops the source; a waiting Emit returns ErrEmitterClosed.
	go func() {
		_, err := e.Emit(ctx, "src_1", batch("f"))
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	e.Remove("src_1")
	if err := <-done; !errors.Is(err, ErrEmitterClosed) {
		t.Fatalf("waiting Emit after Remove: %v", err)
	}
	if e.Unacked("src_1") != 0 {
		t.Fatal("removed source has batches")
	}
}

func TestSummaries(t *testing.T) {
	clk := clock.NewFake(t0)
	read := func(seqs []uint64) ([][]byte, error) {
		out := make([][]byte, len(seqs))
		for i, q := range seqs {
			out[i] = []byte{byte(q)}
		}
		return out, nil
	}
	s, err := NewSummaries(clk, read, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var k sink
	k.fail = true
	s.Connected(&k)
	for i := range watchwire.MaxSummaryPolls + 3 {
		s.Count("src_1", uint64(10+i))
	}
	s.Dropped("src_2", 5)
	s.Dropped("src_2", 0)
	if len(k.sums) != 0 {
		t.Fatal("summaries sent on a failing session")
	}
	k.mu.Lock()
	k.fail = false
	k.mu.Unlock()
	s.Connected(&k)
	if len(k.sums) != 1 {
		t.Fatalf("%d summaries after %d polls", len(k.sums), watchwire.MaxSummaryPolls)
	}
	p := k.sums[0]
	if p.GetPolls() != watchwire.MaxSummaryPolls || p.GetFirstReceipt() != 10 || p.GetLastReceipt() != 10+watchwire.MaxSummaryPolls-1 {
		t.Fatalf("summary %v", p)
	}
	rs, _ := read(func() []uint64 {
		var q []uint64
		for i := range watchwire.MaxSummaryPolls {
			q = append(q, uint64(10+i))
		}
		return q
	}())
	if h := watchwire.ReceiptsHash(rs); string(h[:]) != string(p.GetReceiptsHash()) {
		t.Fatal("receipts hash")
	}
	if next := s.Tick(); !next.Equal(t0.Add(SummaryEvery)) {
		t.Fatalf("next summary at %v", next)
	}
	clk.Advance(SummaryEvery)
	if next := s.Tick(); !next.IsZero() {
		t.Fatalf("next summary at %v", next)
	}
	if len(k.sums) != 3 {
		t.Fatalf("%d summaries", len(k.sums))
	}
	for _, p := range k.sums[1:] {
		switch p.GetSourceId() {
		case "src_1":
			if p.GetPolls() != 3 {
				t.Fatalf("summary %v", p)
			}
		case "src_2":
			if p.GetStreamDropped() != 5 || p.GetPolls() != 0 || len(p.GetReceiptsHash()) != 0 {
				t.Fatalf("summary %v", p)
			}
		}
	}
	s.Disconnected()
	s.Count("src_3", 99)
	s.Flush("src_3")
	if len(k.sums) != 3 {
		t.Fatal("summary sent without a session")
	}
	s.Connected(&k)
	if len(k.sums) != 4 {
		t.Fatal("queued summary not sent on connect")
	}
}

// memSummaries is an in-memory SummaryStore.
type memSummaries struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (m *memSummaries) LoadSummaries(*store.Store) (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.m), nil
}

func (m *memSummaries) SaveSummaries(_ *store.Store, id string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string][]byte{}
	}
	if b == nil {
		delete(m.m, id)
	} else {
		m.m[id] = b
	}
	return nil
}

// Open summaries and summaries queued while no session was connected survive a restart, and the restarted
// summaries cover every counted receipt.
func TestSummariesPersist(t *testing.T) {
	clk := clock.NewFake(t0)
	read := func(seqs []uint64) ([][]byte, error) {
		out := make([][]byte, len(seqs))
		for i, q := range seqs {
			out[i] = []byte{byte(q)}
		}
		return out, nil
	}
	ms := &memSummaries{}
	st := &store.Store{} // memSummaries never touches it
	s, err := NewSummaries(clk, read, nil, st, ms)
	if err != nil {
		t.Fatal(err)
	}
	for i := range watchwire.MaxSummaryPolls + 2 {
		s.Count("src_1", uint64(10+i)) // one full summary queued, two receipts open
	}
	s.Dropped("src_2", 4)
	// Restart.
	s, err = NewSummaries(clk, read, nil, st, ms)
	if err != nil {
		t.Fatal(err)
	}
	var k sink
	s.Connected(&k)
	s.FlushAll()
	var polls uint32
	var dropped uint32
	last := uint64(0)
	for _, p := range k.sums {
		polls += p.GetPolls()
		dropped += p.GetStreamDropped()
		last = max(last, p.GetLastReceipt())
	}
	if polls != watchwire.MaxSummaryPolls+2 || dropped != 4 || last != uint64(10+watchwire.MaxSummaryPolls+1) {
		t.Fatalf("after a restart: %d summaries, %d polls, %d dropped, last receipt %d", len(k.sums), polls, dropped, last)
	}
	if len(ms.m) != 0 {
		t.Fatalf("sent summaries still stored: %v", ms.m)
	}
}
