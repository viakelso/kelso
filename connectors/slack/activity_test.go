package slack_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

const activityChannel = "C0ACTIVITY"

type channelFake struct {
	env     *fakes.Env
	channel *fakes.SlackActivity
}

func (s *channelFake) Backend() *conformance.Backend {
	return &conformance.Backend{Client: s.env.Client(), Credential: fakes.SlackUserToken, Variant: "token"}
}
func rawMessageID(id string) string { _, ts, _ := strings.Cut(id, ":"); return ts }
func (s *channelFake) Write(parent string, at time.Time, size int) conformance.LongReadItem {
	ts := s.channel.Write(rawMessageID(parent), at, size)
	return conformance.LongReadItem{ID: activityChannel + ":" + ts}
}
func (s *channelFake) Edit(id string, at time.Time) { s.channel.Edit(rawMessageID(id), at) }
func (s *channelFake) Remove(id string)             { s.channel.Remove(rawMessageID(id)) }
func slackAt(ts string) time.Time {
	s, f, _ := strings.Cut(ts, ".")
	sec, _ := strconv.ParseInt(s, 10, 64)
	us, _ := strconv.ParseInt(f, 10, 64)
	return time.Unix(sec, us*1000).UTC()
}
func (s *channelFake) Versions() map[string]conformance.LongReadVersion {
	out := map[string]conformance.LongReadVersion{}
	for ts, v := range s.channel.Versions() {
		out[activityChannel+":"+ts] = conformance.LongReadVersion{Version: v, At: slackAt(v)}
	}
	return out
}

// Every shared invariant runs against Slack's existing mutable fake: page bounds, retry, edits/deletions, equal times and split threads.
func TestChannelLongRead(t *testing.T) {
	env := fakes.Start(t)
	conformance.RunLongRead(t, conformance.LongRead{Manifest: loadManifest(t), Op: slack.ChannelActivityList,
		Place: map[string]any{"channel": activityChannel}, Other: map[string]any{"channel": "C0OTHER01"},
		Option: "threads_from", Value: "2025-01-01T00:00:00Z",
		New: func() conformance.LongReadService {
			return &channelFake{env: env, channel: env.Slack.Activity(activityChannel)}
		},
		Excused: func(since time.Time, gaps []longread.Gap, it conformance.LongReadItem) bool {
			return slices.ContainsFunc(gaps, func(g longread.Gap) bool {
				return g.What == longread.GapEdits && it.At.Before(since) ||
					g.What == longread.GapThreadsBefore && it.Parent != "" && it.ParentAt.Before(g.Time)
			})
		},
	})
}

type channelReads struct {
	t        *testing.T
	env      *fakes.Env
	channel  *fakes.SlackActivity
	m        manifest.Manifest
	now      time.Time
	requests []*http.Request
	answer   func(string, []byte) []byte
	status   int
}

func newChannelReads(t *testing.T) *channelReads {
	t.Helper()
	env := fakes.Start(t)
	return &channelReads{t: t, env: env, channel: env.Slack.Activity(activityChannel), m: loadManifest(t),
		now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
}
func (r *channelReads) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req.Clone(req.Context()))
	resp, err := r.env.Client().Transport.RoundTrip(req)
	if err != nil || r.answer == nil {
		return resp, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	body = r.answer(req.URL.Path, body)
	if r.status != 0 {
		resp.StatusCode = r.status
	}
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}
func (r *channelReads) call(in map[string]any) (slack.ChannelActivityPage, error) {
	r.t.Helper()
	args := map[string]any{"channel": activityChannel}
	for k, v := range in {
		args[k] = v
	}
	raw, err := json.Marshal(args)
	if err != nil {
		r.t.Fatal(err)
	}
	i := slices.IndexFunc(r.m.Ops, func(o manifest.Op) bool { return o.ID == "slack.channel.activity.list" })
	if i < 0 {
		r.t.Fatal("activity is missing from the manifest")
	}
	ctx := conformance.NewCtx(context.Background(), r.m, r.m.Ops[i], kit.Connection{ID: "con_x"},
		&conformance.Backend{Client: &http.Client{Transport: r}, Credential: fakes.SlackUserToken, Variant: "token"}, r.now)
	v, err := slack.ChannelActivityList.Invoke(ctx, raw)
	if err != nil {
		return slack.ChannelActivityPage{}, err
	}
	return v.(slack.ChannelActivityPage), nil
}
func (r *channelReads) read(in map[string]any) ([]longread.Item, slack.ChannelActivityPage) {
	r.t.Helper()
	var items []longread.Item
	for range 1000 {
		out, err := r.call(in)
		if err != nil {
			r.t.Fatal(err)
		}
		items = append(items, out.Items...)
		if out.Next == "" {
			return items, out
		}
		in["cursor"] = out.Next
	}
	r.t.Fatal("read did not end")
	return nil, slack.ChannelActivityPage{}
}

// Replies of old parents use their own dates; a later last-reply hint doesn't hide earlier replies in the requested window.
func TestChannelActivityDates(t *testing.T) {
	r := newChannelReads(t)
	since, until := r.now.Add(-time.Hour), r.now.Add(-10*time.Minute)
	old := r.channel.Write("", since.Add(-time.Hour), 10)
	oldReply := r.channel.Write(old, since.Add(time.Minute), 10)
	parent := r.channel.Write("", since.Add(2*time.Minute), 10)
	reply := r.channel.Write(parent, since.Add(3*time.Minute), 10)
	r.channel.Write(parent, until.Add(time.Minute), 10)
	items, last := r.read(map[string]any{"since": since.Format(time.RFC3339), "until": until.Format(time.RFC3339), "limit": 1})
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	want := []string{activityChannel + ":" + oldReply, activityChannel + ":" + parent, activityChannel + ":" + reply}
	if !slices.Equal(ids, want) || !last.CoveredUntil.Equal(until) || last.Resume == "" || !last.Complete || !last.Until.Equal(until) {
		t.Fatalf("%v, last %+v", ids, last)
	}
	if slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool { return g.What == longread.GapThreadsBefore }) {
		t.Fatal("an absent older history was reported as missing threads")
	}
}

// Missing or stale metadata must not turn a thread with an observed in-window reply into an empty one.
func TestChannelActivityUnreliableReplyHints(t *testing.T) {
	for _, hint := range []string{"", "stale"} {
		t.Run(hint, func(t *testing.T) {
			r := newChannelReads(t)
			since := r.now.Add(-time.Hour)
			parent := r.channel.Write("", since.Add(-time.Hour), 10)
			reply := r.channel.Write(parent, since.Add(time.Minute), 10)
			latest := ""
			if hint == "stale" {
				latest = parent
			}
			r.channel.ReplyHints(parent, latest, reply)
			items, _ := r.read(map[string]any{"since": since.Format(time.RFC3339)})
			if len(items) != 1 || items[0].ID != activityChannel+":"+reply {
				t.Fatalf("%+v", items)
			}
		})
	}
}

// The default lookback is visible, can be widened without another permission, and stays explicit in a resumed read.
func TestChannelActivityThreadLookback(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	parent := r.channel.Write("", since.Add(-100*24*time.Hour), 10)
	reply := r.channel.Write(parent, since.Add(time.Minute), 10)
	items, last := r.read(map[string]any{"since": since.Format(time.RFC3339)})
	if len(items) != 0 || !last.ThreadsFrom.Equal(since.Add(-90*24*time.Hour)) ||
		!slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool {
			return g.What == longread.GapThreadsBefore && g.Time.Equal(last.ThreadsFrom)
		}) {
		t.Fatalf("default: %+v %+v", items, last)
	}
	from := since.Add(-101 * 24 * time.Hour)
	items, last = r.read(map[string]any{"since": since.Format(time.RFC3339), "threads_from": from.Format(time.RFC3339)})
	if len(items) != 1 || items[0].ID != activityChannel+":"+reply || !last.ThreadsFrom.Equal(from) {
		t.Fatalf("widened: %+v %+v", items, last)
	}
	r.now = r.now.Add(time.Hour)
	_, next := r.read(map[string]any{"resume": last.Resume})
	if !next.ThreadsFrom.Equal(from) {
		t.Fatalf("resume moved explicit lookback: %+v", next)
	}
}

// Ordinary messages are fetched in batches, not by issuing a replies request for each one.
func TestChannelActivityBatchesUnthreadedMessages(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	for i := range 90 {
		r.channel.Write("", since.Add(time.Duration(i+1)*time.Second), 10)
	}
	items, _ := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": 100})
	if len(items) != 90 || len(r.requests) > 5 {
		t.Fatalf("%d items, %d requests", len(items), len(r.requests))
	}
	for _, req := range r.requests {
		if strings.HasSuffix(req.URL.Path, "conversations.replies") {
			t.Fatal("unthreaded message fetched as a thread")
		}
	}
}

// Removing the active parent between pages moves on; access failures and malformed pages remain errors.
func TestChannelActivityParentDisappears(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	parent := r.channel.Write("", since.Add(time.Minute), 10)
	r.channel.Write(parent, since.Add(2*time.Minute), 10)
	next := r.channel.Write("", since.Add(3*time.Minute), 10)
	in := map[string]any{"since": since.Format(time.RFC3339), "limit": 1}
	first, err := r.call(in)
	if err != nil || first.Continues != activityChannel+":"+parent {
		t.Fatalf("first %+v %v", first, err)
	}
	r.channel.Remove(parent)
	in["cursor"] = first.Next
	items, _ := r.read(in)
	if len(items) != 1 || items[0].ID != activityChannel+":"+next {
		t.Fatalf("%+v", items)
	}
}

func TestChannelActivityRejectsUnfaithfulPages(t *testing.T) {
	for _, body := range []string{
		`{"ok":true,"has_more":false}`, `{"ok":true,"messages":null,"has_more":false}`,
		`{"ok":true,"messages":{},"has_more":false}`, `{"ok":true,"messages":[],"has_more":false} {}`,
		`{"ok":true,"messages":[]}`, `{"ok":true,"messages":[],"has_more":"no"}`,
		`{"ok":true,"messages":[],"response_metadata":{"next_cursor":false}}`,
	} {
		t.Run(body, func(t *testing.T) {
			r := newChannelReads(t)
			r.answer = func(string, []byte) []byte { return []byte(body) }
			if out, err := r.call(map[string]any{"since": r.now.Add(-time.Hour).Format(time.RFC3339)}); err == nil || out.Complete {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}

// Optional display fields and unrelated Slack payloads do not make a timestamped message unreadable.
func TestChannelActivityOptionalFields(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	ts := r.channel.Write("", since.Add(time.Minute), 10)
	r.answer = func(_ string, b []byte) []byte {
		var doc map[string]any
		if json.Unmarshal(b, &doc) != nil {
			return b
		}
		if messages, ok := doc["messages"].([]any); ok {
			for _, v := range messages {
				if m, ok := v.(map[string]any); ok {
					delete(m, "text")
					m["files"] = map[string]any{"unrelated": "shape"}
					m["new_field"] = []any{true, "x"}
				}
			}
		}
		out, _ := json.Marshal(doc)
		return out
	}
	items, last := r.read(map[string]any{"since": since.Format(time.RFC3339)})
	if len(items) != 1 || items[0].ID != activityChannel+":"+ts || items[0].Text != "" || !last.Complete {
		t.Fatalf("%+v %+v", items, last)
	}
}

// A service cap is carried to the last page, beside the coverage gaps, rather than looking like an empty complete history.
func TestChannelActivityServiceCap(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	r.channel.Write("", since.Add(time.Minute), 10)
	r.answer = func(_ string, b []byte) []byte {
		var doc map[string]any
		if json.Unmarshal(b, &doc) != nil {
			return b
		}
		doc["is_limited"] = true
		out, _ := json.Marshal(doc)
		return out
	}
	items, last := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": 1})
	if len(items) != 1 || last.Complete || !last.Incomplete.Has("service_cap") || len(last.NotCovered) == 0 {
		t.Fatalf("%+v %+v", items, last)
	}
}

// Continuation text is used as a completeness signal within the kit's bound, even though no Slack cursor is retained.
func TestChannelActivityContinuationBound(t *testing.T) {
	for _, size := range []int{2048, 2049} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			r := newChannelReads(t)
			since := r.now.Add(-time.Hour)
			for i := range 150 {
				r.channel.Write("", since.Add(time.Duration(i+1)*time.Second), 10)
			}
			r.answer = func(_ string, b []byte) []byte {
				var doc map[string]any
				if json.Unmarshal(b, &doc) != nil {
					return b
				}
				if more, _ := doc["has_more"].(bool); more {
					doc["response_metadata"] = map[string]any{"next_cursor": strings.Repeat("x", size)}
				}
				out, _ := json.Marshal(doc)
				return out
			}
			in := map[string]any{"since": since.Format(time.RFC3339), "limit": 100}
			if size == 2048 {
				items, _ := r.read(in)
				if len(items) != 150 {
					t.Fatalf("%d items", len(items))
				}
			} else {
				if _, err := r.call(in); err == nil || strings.Contains(err.Error(), strings.Repeat("x", 32)) {
					t.Fatalf("unsafe success/error: %v", err)
				}
			}
		})
	}
}

// Slack refusals are not reinterpreted as an empty successful list.
func TestChannelActivityServiceError(t *testing.T) {
	r := newChannelReads(t)
	r.answer = func(string, []byte) []byte {
		return []byte(`{"ok":false,"error":"channel_not_found","messages":{},"has_more":"irrelevant","text":"body-marker"}`)
	}
	if out, err := r.call(map[string]any{"since": r.now.Add(-time.Hour).Format(time.RFC3339)}); err == nil || out.Complete || strings.Contains(err.Error(), "body-marker") {
		t.Fatalf("%+v %v", out, err)
	}
}

// Changing a supplied end cannot widen the already sealed read, even when a client reuses its continuation.
func TestChannelActivityKeepsItsEnd(t *testing.T) {
	r := newChannelReads(t)
	since, until := r.now.Add(-time.Hour), r.now.Add(-20*time.Minute)
	for i := range 4 {
		r.channel.Write("", since.Add(time.Duration(i+1)*10*time.Minute), 10)
	}
	in := map[string]any{"since": since.Format(time.RFC3339), "until": until.Format(time.RFC3339), "limit": 1}
	first, err := r.call(in)
	if err != nil || first.Next == "" {
		t.Fatalf("%+v %v", first, err)
	}
	in["cursor"], in["until"] = first.Next, r.now.Format(time.RFC3339)
	if out, err := r.call(in); err == nil {
		if !out.Until.Equal(until) {
			t.Fatalf("read's end moved: %+v", out)
		}
		for _, item := range out.Items {
			if !item.At.Before(until) {
				t.Fatalf("unapproved item: %+v", item)
			}
		}
	}
}

// A malformed successful document cannot panic or give an unidentifiable message; the runtime still bounds the page.
func FuzzChannelActivityPage(f *testing.F) {
	env := fakes.Start(f)
	env.Slack.Activity(activityChannel)
	m := loadManifest(f)
	for _, b := range []string{`{"ok":true,"messages":[],"has_more":false}`, `{"ok":true,"messages":[],"has_more":true}`, `{"ok":true,"messages":null}`} {
		f.Add([]byte(b))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &channelReads{t: t, env: env, m: m, now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), answer: func(string, []byte) []byte { return b }}
		out, err := r.call(map[string]any{"since": "2026-03-01T10:00:00Z"})
		if len(r.requests) > longread.MaxRequests {
			t.Fatal("page exceeded its request bound")
		}
		if err != nil {
			return
		}
		for _, it := range out.Items {
			if !strings.HasPrefix(it.ID, activityChannel+":") || it.At.IsZero() {
				t.Fatalf("unidentifiable item: %+v", it)
			}
		}
	})
}

// A missing or unreadable conversation is not a successful empty history, including on an empty requested window.
func TestChannelActivityAccessRefusal(t *testing.T) {
	for _, channel := range []string{"C0NOSUCHCH", fakes.SlackFinance} {
		env := fakes.Start(t)
		m := loadManifest(t)
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.channel.activity.list" })
		ctx := conformance.NewCtx(t.Context(), m, m.Ops[i], kit.Connection{ID: "con_x"}, &conformance.Backend{Client: env.Client(), Credential: fakes.SlackBotToken, Variant: "token"}, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC))
		b, _ := json.Marshal(map[string]any{"channel": channel, "since": "2026-02-01T00:00:00Z", "until": "2026-02-01T00:00:00Z"})
		_, err := slack.ChannelActivityList.Invoke(ctx, b)
		var serviceErr *kit.Error
		if !errors.As(err, &serviceErr) || serviceErr.Class != kit.ErrNotFound {
			t.Fatalf("%s: %v", channel, err)
		}
	}
}

// The start is inclusive and the fixed end exclusive for both ordinary messages and older threads' replies.
func TestChannelActivityTimeBoundaries(t *testing.T) {
	r := newChannelReads(t)
	since, until := r.now.Add(-time.Hour), r.now.Add(-10*time.Minute)
	parent := r.channel.Write("", since.Add(-time.Hour), 10)
	reply := r.channel.Write(parent, since, 10)
	message := r.channel.Write("", since, 10)
	r.channel.Write("", until, 10)
	r.channel.Write(parent, until, 10)
	items, _ := r.read(map[string]any{"since": since.Format(time.RFC3339), "until": until.Format(time.RFC3339), "limit": 1})
	if len(items) != 2 || items[0].ID != activityChannel+":"+reply || items[1].ID != activityChannel+":"+message {
		t.Fatalf("boundary items: %+v", items)
	}
}

// A broadcast reply may occur in both lists, but it keeps one identity and parent rather than becoming a second message.
func TestChannelActivityBroadcastIdentity(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	parent := r.channel.Write("", since.Add(-time.Hour), 10)
	reply := r.channel.Write(parent, since.Add(time.Minute), 10)
	r.channel.Broadcast(reply)
	items, _ := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": 1})
	if len(items) < 2 {
		t.Fatalf("broadcast wasn't in both lists: %+v", items)
	}
	for _, item := range items {
		if item.ID != activityChannel+":"+reply || item.Parent != activityChannel+":"+parent || item.Kind != "reply" {
			t.Fatalf("broadcast identity: %+v", item)
		}
	}
}

// Even an empty window checks visibility, but scanning old parents cannot contribute anything to it.
func TestChannelActivityEmptyWindowOnlyChecksVisibility(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	r.channel.Write("", since.Add(-100*24*time.Hour), 10)
	r.channel.Write("", since.Add(-time.Hour), 10)
	items, last := r.read(map[string]any{"since": since.Format(time.RFC3339), "until": since.Format(time.RFC3339)})
	if len(items) != 0 || !last.Complete || len(r.requests) != 1 || slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool { return g.What == longread.GapThreadsBefore }) {
		t.Fatalf("empty: %+v, %d requests", last, len(r.requests))
	}
}

// Invalid thread dates are refused before any history can be requested.
func TestChannelActivityThreadStartRefusesInvalid(t *testing.T) {
	for _, from := range []string{"not-a-time", "2026-03-01T11:01:00Z"} {
		r := newChannelReads(t)
		_, err := r.call(map[string]any{"since": "2026-03-01T11:00:00Z", "threads_from": from})
		var refused *kit.CallError
		if !errors.As(err, &refused) || refused.Code != "invalid_input" || len(r.requests) != 0 {
			t.Fatalf("%q: %v, sent %d", from, err, len(r.requests))
		}
	}
}

func TestChannelActivityBroadcastDoesNotReplayThread(t *testing.T) {
	for _, limit := range []int{1, 100} {
		r := newChannelReads(t)
		since := r.now.Add(-time.Hour)
		parent := r.channel.Write("", since.Add(-time.Hour), 10)
		ordinary := r.channel.Write(parent, since.Add(time.Minute), 10)
		for i := 2; i <= 4; i++ {
			r.channel.Broadcast(r.channel.Write(parent, since.Add(time.Duration(i)*time.Minute), 10))
		}
		items, _ := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": limit})
		n := 0
		for _, it := range items {
			if it.ID == activityChannel+":"+ordinary {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("limit %d: ordinary reply returned %d times", limit, n)
		}
	}
}

func TestChannelActivityExcludedLargeProbe(t *testing.T) {
	for _, empty := range []bool{false, true} {
		r := newChannelReads(t)
		since := r.now.Add(-time.Hour)
		r.m.Limits = &manifest.Limits{MaxResponseBytes: 4096}
		r.channel.Write("", since.Add(-100*24*time.Hour), 10000)
		recent := r.channel.Write("", since.Add(time.Minute), 10)
		in := map[string]any{"since": since.Format(time.RFC3339)}
		if empty {
			in["until"] = since.Format(time.RFC3339)
		}
		items, last := r.read(in)
		if !empty && !slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool {
			return g.What == longread.GapThreadsBefore && g.Time.Equal(last.ThreadsFrom)
		}) {
			t.Fatal("excluded older history was not named")
		}
		if !last.Complete || !empty && (len(items) != 1 || items[0].ID != activityChannel+":"+recent) || empty && len(items) != 0 {
			t.Fatalf("%+v %+v", items, last)
		}
	}
}

func TestChannelActivityNamesNonTextContent(t *testing.T) {
	r := newChannelReads(t)
	_, last := r.read(map[string]any{"since": r.now.Add(-time.Hour).Format(time.RFC3339)})
	for _, kind := range []string{"files", "attachments", "blocks"} {
		if !slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool { return g.What == longread.GapOtherContent && slices.Contains(g.Kinds, kind) }) {
			t.Fatalf("missing %s: %+v", kind, last.NotCovered)
		}
	}
}

func TestChannelActivityLargeProbeKeepsRefusal(t *testing.T) {
	r := newChannelReads(t)
	r.m.Limits = &manifest.Limits{MaxResponseBytes: 4096}
	calls := 0
	r.answer = func(_ string, _ []byte) []byte {
		calls++
		if calls == 1 {
			return []byte(strings.Repeat("x", 10000))
		}
		return []byte(`{"ok":false,"error":"channel_not_found"}`)
	}
	_, err := r.call(map[string]any{"since": r.now.Add(-time.Hour).Format(time.RFC3339)})
	var serviceErr *kit.Error
	if !errors.As(err, &serviceErr) || serviceErr.Class != kit.ErrNotFound {
		t.Fatalf("refusal: %v", err)
	}
}

func TestChannelActivityLargeHTTPRefusalStaysError(t *testing.T) {
	r := newChannelReads(t)
	r.status = 403
	r.m.Limits = &manifest.Limits{MaxResponseBytes: 4096}
	r.answer = func(string, []byte) []byte { return []byte(strings.Repeat("x", 10000)) }
	_, err := r.call(map[string]any{"since": r.now.Add(-time.Hour).Format(time.RFC3339)})
	var service *kit.Error
	if !errors.As(err, &service) || service.Status != 403 || len(r.requests) != 1 {
		t.Fatalf("%v, %d requests", err, len(r.requests))
	}
}

func TestChannelActivityParentOnlyDisappearsDuringThread(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	parent := r.channel.Write("", since.Add(time.Minute), 10)
	reply := r.channel.Write(parent, since.Add(2*time.Minute), 10)
	in := map[string]any{"since": since.Format(time.RFC3339), "limit": 1}
	first, err := r.call(in)
	if err != nil || first.Continues != activityChannel+":"+parent {
		t.Fatalf("%+v %v", first, err)
	}
	r.channel.RemoveParent(parent)
	in["cursor"] = first.Next
	items, _ := r.read(in)
	if len(items) != 1 || items[0].ID != activityChannel+":"+reply {
		t.Fatalf("%+v", items)
	}
}

func TestChannelActivityLargeProbeKeepsProgressAtRateRefusal(t *testing.T) {
	r := newChannelReads(t)
	since := r.now.Add(-time.Hour)
	r.m.Limits = &manifest.Limits{MaxResponseBytes: 4096}
	r.channel.Write("", since.Add(-100*24*time.Hour), 10000)
	recent := r.channel.Write("", since.Add(time.Minute), 10)
	calls := 0
	r.answer = func(_ string, b []byte) []byte {
		calls++
		if calls == 2 {
			return []byte(`{"ok":false,"error":"ratelimited"}`)
		}
		return b
	}
	in := map[string]any{"since": since.Format(time.RFC3339)}
	first, err := r.call(in)
	if err != nil || first.Next == "" {
		t.Fatalf("progress: %+v %v", first, err)
	}
	in["cursor"] = first.Next
	items, last := r.read(in)
	if len(items) != 1 || items[0].ID != activityChannel+":"+recent || !last.Complete {
		t.Fatalf("%+v %+v", items, last)
	}
	if len(r.requests) < 3 || r.requests[2].URL.Query().Get("oldest") != r.requests[1].URL.Query().Get("oldest") {
		t.Fatal("retried excluded body instead of access check")
	}
}

// A newest subset must never advance oldest past replies Slack has not returned.
func TestChannelActivityCompleteBoundedReplies(t *testing.T) {
	for _, limit := range []int{1, 100} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			r := newChannelReads(t)
			since := r.now.Add(-time.Hour)
			parent := r.channel.Write("", since.Add(-time.Hour), 10)
			var want []string
			for i := range 205 {
				ts := r.channel.Write(parent, since.Add(time.Duration(i+1)*time.Second), 10)
				want = append(want, activityChannel+":"+ts)
			}
			items, last := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": limit})
			var got []string
			for _, item := range items {
				got = append(got, item.ID)
			}
			if !slices.Equal(got, want) || !last.Complete {
				t.Fatalf("got %d replies, want %d, complete %v", len(got), len(want), last.Complete)
			}
		})
	}
}

// A hidden deleted parent still discovers surviving replies on either side of since.
func TestChannelActivityDeletedParentHints(t *testing.T) {
	for _, before := range []bool{false, true} {
		r := newChannelReads(t)
		since := r.now.Add(-time.Hour)
		at := since.Add(time.Minute)
		if before {
			at = since.Add(-time.Hour)
		}
		parent := r.channel.Write("", at, 10)
		reply := r.channel.Write(parent, since.Add(2*time.Minute), 10)
		r.channel.RemoveParent(parent)
		items, last := r.read(map[string]any{"since": since.Format(time.RFC3339), "limit": 1})
		if len(items) != 1 || items[0].ID != activityChannel+":"+reply || items[0].Parent != activityChannel+":"+parent || before && !last.Complete || !before && (last.Complete || last.Omitted != 1) {
			t.Fatalf("old parent %v: %+v, %+v", before, items, last)
		}
	}
}

// A beginning read omits oldest, and even an empty epoch window uses real positive equal bounds to check access.
func TestChannelActivityBeginningAndEpochEmpty(t *testing.T) {
	for _, empty := range []bool{false, true} {
		r := newChannelReads(t)
		r.channel.Write("", r.now.Add(-time.Hour), 10)
		in := map[string]any{"since": "1970-01-01T00:00:00Z"}
		if empty {
			in["until"] = in["since"]
		}
		items, last := r.read(in)
		want := 1
		if empty {
			want = 0
		}
		if len(items) != want || !last.Complete {
			t.Fatalf("empty %v: %+v, %+v", empty, items, last)
		}
		for _, req := range r.requests {
			q := req.URL.Query()
			if q.Get("oldest") == "0.000000" || empty && (q.Get("oldest") == "" || q.Get("oldest") != q.Get("latest")) {
				t.Fatalf("bounds: %s", req.URL.RawQuery)
			}
		}
	}
}
