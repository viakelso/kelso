package slack

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
)

// ChannelActivityIn reads messages and replies in one conversation.
type ChannelActivityIn struct {
	Channel     string `json:"channel" kelso:"summary,target" doc:"Conversation id: a public/private channel, DM or group DM." jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	ThreadsFrom string `json:"threads_from,omitempty" kelso:"summary" doc:"Look for replies in parents written from this RFC 3339 time. Default: 90 days before since. An earlier time widens the lookback without another permission." jsonschema:"maxLength=64,format=date-time"`
	longread.Input
	longread.EndInput
}

// ChannelActivityPage names the fixed end and effective thread lookback beside the shared page.
type ChannelActivityPage struct {
	longread.Output
	Until       time.Time `json:"until"`
	ThreadsFrom time.Time `json:"threads_from"`
}

const channelActivityID = "slack.channel.activity.list"
const threadLookback = 90 * 24 * time.Hour

// ChannelActivityList uses the shared read, cursor, approval and page bounds; only its reader knows Slack's time ranges and threads.
var ChannelActivityList = kit.Op[ChannelActivityIn, ChannelActivityPage]{
	ID: channelActivityID, Version: 1, Title: "Read a conversation's activity between dates",
	Summary: "Read the activity of Slack channel {channel}", Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in ChannelActivityIn) (kit.Preview, error) {
		p, err := longread.Preview(ctx, in.Input, channelActivityReader(ctx, in))
		if err != nil {
			return kit.Preview{}, err
		}
		if p.Names["threads_from"] == "" {
			since, _ := time.Parse(time.RFC3339, p.Names["since"])
			p.Names["threads_from"] = threadStart(longread.Window{Since: since}).UTC().Format(time.RFC3339Nano)
			p.Text += " Threads are looked at from " + p.Names["threads_from"] + "."
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in ChannelActivityIn) (ChannelActivityPage, error) {
		out, err := longread.Read(ctx, in.Input, channelActivityReader(ctx, in))
		return ChannelActivityPage{Output: out, Until: out.Window().Until, ThreadsFrom: threadStart(out.Window())}, err
	},
}

func threadStart(w longread.Window) time.Time {
	var at time.Time
	if w.Option != "" {
		at, _ = time.Parse(time.RFC3339, w.Option)
	} else {
		at = w.Since.Add(-threadLookback)
	}
	if at.Before(time.Unix(0, 0)) {
		return time.Unix(0, 0).UTC()
	}
	return at.UTC()
}

func channelActivityReader(ctx kit.Ctx, in ChannelActivityIn) longread.Reader[slackActivityAt] {
	return longread.Reader[slackActivityAt]{Op: channelActivityID, Place: longread.Place{Type: "slack.channel", ID: in.Channel}, End: &in.EndInput,
		Option: in.ThreadsFrom, OptionName: "threads_from",
		Always: func(longread.Window) []longread.Gap {
			return []longread.Gap{{What: longread.GapDeletions}, {What: longread.GapEdits}, {What: longread.GapRetention},
				{What: longread.GapOtherContent, Kinds: []string{"files", "canvases", "reactions", "attachments", "blocks"}}}
		},
		Begin: func(w longread.Window) (slackActivityAt, error) {
			if w.Option != "" {
				at, err := time.Parse(time.RFC3339, w.Option)
				if err != nil || at.After(w.Since) {
					return slackActivityAt{}, &kit.CallError{Code: problem.InvalidInput, Reason: "threads_from must be an RFC 3339 time no later than since"}
				}
			}
			return slackActivityAt{Range: newSlackRange(boundary(threadStart(w)), boundary(w.Since))}, nil
		},
		Step: func(t *longread.Turn[slackActivityAt]) error {
			return (&slackActivity{t: t, ctx: ctx, channel: in.Channel}).read()
		},
	}
}

// A range grows after a completed stretch and halves when it doesn't fit. Its size, unlike an interval stack or a list of parents,
// stays constant in the cursor; messages read ahead are fetched again only after a page ends.
type slackRange struct {
	At   int64 `json:"a"`
	To   int64 `json:"t"`
	Span int64 `json:"s"`
}

func newSlackRange(from, to int64) slackRange { return slackRange{At: from, To: to, Span: to - from} }
func (r *slackRange) narrow() bool {
	if r.To-r.At <= 1 {
		return false
	}
	r.Span = (r.To - r.At) / 2
	r.To = r.At + r.Span
	return true
}
func (r *slackRange) next(end int64) {
	r.At = r.To
	r.Span = min(max(r.Span, 1)*2, end-r.At)
	r.To = r.At + r.Span
}

type slackActivityAt struct {
	Older  bool           `json:"o,omitempty"`
	Phase  int            `json:"p"` // visibility/lookback probe, old parents, new messages
	Range  slackRange     `json:"r"`
	Thread *slackThreadAt `json:"t,omitempty"`
}
type slackThreadAt struct {
	TS    string     `json:"t"`
	Range slackRange `json:"r"`
}
type activityMessage struct {
	Type       string `json:"type"`
	TS         string `json:"ts"`
	ThreadTS   string `json:"thread_ts"`
	ReplyCount int    `json:"reply_count"`
	User       string `json:"user"`
	Text       string `json:"text"`
	Hidden     bool   `json:"hidden"`
	Edited     *struct {
		TS string `json:"ts"`
	} `json:"edited"`
	LatestReply string `json:"latest_reply"`
	Replies     []struct {
		TS string `json:"ts"`
	} `json:"replies"`
}
type activityPage struct {
	envelope
	Messages json.RawMessage `json:"messages"`
	More     *bool           `json:"has_more"`
	Limited  bool            `json:"is_limited"`
	Metadata *struct {
		Next *string `json:"next_cursor"`
	} `json:"response_metadata"`
}

type slackActivity struct {
	t       *longread.Turn[slackActivityAt]
	ctx     kit.Ctx
	channel string
}

var errActivityThreadGone = errors.New("slack: the recorded thread is gone")

func (a *slackActivity) page(path string, r slackRange, parent string, size int) ([]activityMessage, bool, error) {
	oldest := ""
	if r.At > 1 {
		oldest = slackStamp(r.At - 1)
	}
	req := a.t.Request("GET", path, kit.Query("channel", a.channel), kit.QueryIf("ts", parent),
		kit.QueryIf("oldest", oldest), kit.Query("latest", slackStamp(max(1, r.To))), kit.Query("limit", size))
	resp, err := a.t.DoRaw(req)
	if err != nil {
		return nil, false, err
	}
	var status envelope
	if resp != nil && !utf8.Valid(resp.Body) {
		return nil, false, kit.ErrUpstreamBody
	}
	if err := a.t.Decode(resp, &status); err != nil {
		return nil, false, err
	}
	if !status.OK {
		if parent != "" && status.Error == "thread_not_found" {
			return nil, false, errActivityThreadGone
		}
		if status.Error == "" {
			return nil, false, kit.ErrUpstreamBody
		}
		return nil, false, errorFor(resp, status.env(), now(a.ctx))
	}
	var raw activityPage
	if json.Unmarshal(resp.Body, &raw) != nil {
		return nil, false, kit.ErrUpstreamBody
	}
	b := bytes.TrimSpace(raw.Messages)
	if len(b) == 0 || b[0] != '[' || raw.More == nil && (raw.Metadata == nil || raw.Metadata.Next == nil) {
		return nil, false, kit.ErrUpstreamBody
	}
	more := raw.More != nil && *raw.More
	if raw.Metadata != nil && raw.Metadata.Next != nil {
		if len(*raw.Metadata.Next) > kit.MaxServiceCursorLen {
			return nil, false, kit.ErrUpstreamBody
		}
		more = more || *raw.Metadata.Next != ""
	}
	var messages []activityMessage
	if json.Unmarshal(b, &messages) != nil {
		return nil, false, kit.ErrUpstreamBody
	}
	if raw.Limited {
		a.t.Short("service_cap")
	}
	slices.SortStableFunc(messages, func(x, y activityMessage) int {
		a, _ := messageMicro(x.TS)
		b, _ := messageMicro(y.TS)
		return cmp.Compare(a, b)
	})
	return messages, more, nil
}

func (a *slackActivity) read() error {
	s := a.t.State()
	w := a.t.Window()
	if s.Phase < 0 || s.Phase > 2 || s.Range.At < 0 || s.Range.To < s.Range.At {
		return kit.ErrCursorInvalid
	}
	if s.Thread != nil {
		return a.thread(s)
	}
	if s.Phase == 0 {
		from := boundary(threadStart(w))
		var messages []activityMessage
		more := s.Older
		var err error
		if s.Older || boundary(w.Since) >= boundary(w.Until) {
			// Equal exclusive bounds establish access without reading the excluded body again.
			_, _, err = a.page("/conversations.history", slackRange{At: max(1, boundary(w.Since)) + 1, To: max(1, boundary(w.Since))}, "", 1)
		} else {
			messages, more, err = a.page("/conversations.history", newSlackRange(0, max(1, from)), "", 1)
			if errors.Is(err, kit.ErrResponseTooLarge) {
				var service *kit.Error
				if errors.As(err, &service) && service.Status >= 400 {
					return err
				}
				s.Older = true
				a.t.Move(s, "")
				return nil
			}
		}
		if err != nil {
			return err
		}
		if from > 0 && len(messages) > 0 {
			if at, ok := messageMicro(messages[0].TS); !ok || at >= from {
				return kit.ErrUpstreamBody
			}
		}
		if boundary(w.Since) >= boundary(w.Until) {
			a.t.End(w.Until)
			return nil
		}
		if from > 0 && (len(messages) > 0 || more) {
			a.t.Sign(longread.Gap{What: longread.GapThreadsBefore, Time: threadStart(w)})
		}
		s.Phase = 1
		a.t.Move(s, "")
		return nil
	}
	end := boundary(w.Since)
	if s.Phase == 2 {
		end = boundary(w.Until)
	}
	if s.Range.At >= end {
		if s.Phase == 2 {
			a.t.End(w.Until)
		} else {
			s.Phase, s.Range = 2, newSlackRange(boundary(w.Since), boundary(w.Until))
			a.t.Move(s, "")
		}
		return nil
	}
	if s.Range.At >= s.Range.To {
		s.Range.next(end)
		a.t.Move(s, "")
		return nil
	}
	var messages []activityMessage
	var more bool
	_, err := a.t.Fetch(100, func(size int) error {
		var err error
		messages, more, err = a.page("/conversations.history", s.Range, "", size)
		return err
	})
	if errors.Is(err, longread.ErrItemTooLarge) || err == nil && more {
		if s.Range.narrow() {
			a.t.Move(s, "")
			return nil
		}
		if err == nil {
			return kit.ErrUpstreamBody
		}
		before := microTime(max(0, s.Range.At-1))
		s.Range.next(end)
		a.t.TooLarge(s, "", before)
		return nil
	}
	if err != nil {
		return err
	}
	for _, m := range messages {
		at, ok := messageMicro(m.TS)
		if !ok {
			a.t.Withhold(s, "")
			continue
		}
		if at < s.Range.At || at >= s.Range.To {
			return kit.ErrUpstreamBody
		}
		s.Range.At = at + 1
		if m.Type != "" && m.Type != "message" {
			a.t.Withhold(s, "")
			continue
		}
		if m.ThreadTS != "" {
			if _, ok := messageMicro(m.ThreadTS); !ok {
				a.t.Withhold(s, "")
				continue
			}
		}
		parent := m.TS
		readThread := m.hasReplies()
		if s.Phase == 1 {
			readThread = readThread && !m.repliesBefore(boundary(w.Since))
		} else {
			if m.ThreadTS != "" && m.ThreadTS != m.TS {
				readThread = false
			}
			if readThread {
				s.Thread = &slackThreadAt{TS: parent, Range: newSlackRange(boundary(w.Since), boundary(w.Until))}
			}
			if m.Hidden {
				a.t.Withhold(s, a.within(s))
			} else if err := a.t.Give(a.item(m), s, a.within(s)); err != nil {
				return err
			}
		}
		if readThread {
			s.Thread = &slackThreadAt{TS: parent, Range: newSlackRange(boundary(w.Since), boundary(w.Until))}
			a.t.Move(s, a.within(s))
			for s.Thread != nil {
				if err := a.thread(s); err != nil {
					return err
				}
				s = a.t.State()
			}
		} else {
			a.t.Move(s, "")
		}
	}
	s.Range.next(end)
	a.t.Move(s, "")
	return nil
}

func (a *slackActivity) within(s slackActivityAt) string {
	if s.Thread == nil {
		return ""
	}
	return itemKey(a.channel, s.Thread.TS)
}

func (a *slackActivity) thread(s slackActivityAt) error {
	r := &s.Thread.Range
	end := boundary(a.t.Window().Until)
	if r.At >= end {
		s.Thread = nil
		a.t.Move(s, "")
		return nil
	}
	var messages []activityMessage
	var more bool
	_, err := a.t.Fetch(100, func(size int) error {
		var err error
		messages, more, err = a.page("/conversations.replies", *r, s.Thread.TS, size)
		return err
	})
	if errors.Is(err, errActivityThreadGone) {
		s.Thread = nil
		a.t.Move(s, "")
		return nil
	}
	if errors.Is(err, longread.ErrItemTooLarge) {
		// Slack repeats the parent. If that alone is too large, no narrower reply window can be read.
		_, _, parentErr := a.page("/conversations.replies", newSlackRange(0, 1), s.Thread.TS, 1)
		if errors.Is(parentErr, kit.ErrResponseTooLarge) {
			a.t.Sign(longread.Gap{What: longread.GapTooLarge, IDs: []string{itemKey(a.channel, s.Thread.TS)}})
			a.t.Short("withheld")
			s.Thread = nil
			a.t.Move(s, "")
			return nil
		}
		if parentErr != nil {
			return parentErr
		}
		if !r.narrow() {
			before := microTime(max(0, r.At-1))
			r.next(end)
			a.t.TooLarge(s, a.within(s), before)
		}
		a.t.Move(s, a.within(s))
		return nil
	}
	if err != nil {
		return err
	}
	// With latest set Slack selects the newest subset, even though it sorts that subset ascending.
	// Emit only complete time slices, so advancing oldest cannot skip unseen earlier replies.
	if more {
		if !r.narrow() {
			return kit.ErrUpstreamBody
		}
		a.t.Move(s, a.within(s))
		return nil
	}
	for _, m := range messages {
		if m.TS == s.Thread.TS {
			continue
		}
		at, ok := messageMicro(m.TS)
		if !ok || m.ThreadTS != s.Thread.TS {
			a.t.Withhold(s, a.within(s))
			continue
		}
		if at < r.At || at >= r.To {
			return kit.ErrUpstreamBody
		}
		r.At = at + 1
		if m.Hidden || m.Type != "" && m.Type != "message" {
			a.t.Withhold(s, a.within(s))
			continue
		}
		if err := a.t.Give(a.item(m), s, a.within(s)); err != nil {
			return err
		}
	}
	r.next(end)
	if r.At >= end {
		s.Thread = nil
	}
	a.t.Move(s, a.within(s))
	return nil
}

func (m activityMessage) hasReplies() bool {
	return m.ReplyCount > 0 || m.ThreadTS == m.TS || len(m.Replies) > 0 || m.LatestReply != ""
}
func (m activityMessage) repliesBefore(since int64) bool {
	last, ok := messageMicro(m.LatestReply)
	parent, valid := messageMicro(m.TS)
	if !ok || !valid || last < parent || last >= since {
		return false
	}
	for _, reply := range m.Replies {
		if at, ok := messageMicro(reply.TS); !ok || at > last {
			return false
		}
	}
	return true
}

func (a *slackActivity) item(m activityMessage) longread.Item {
	at, _ := messageMicro(m.TS)
	out := longread.Item{Type: ItemMessage, ID: itemKey(a.channel, m.TS), Kind: "message", At: microTime(at),
		Version: m.TS, Author: m.User, Text: m.Text}
	if m.ThreadTS != "" && m.ThreadTS != m.TS {
		out.Kind, out.Parent = "reply", itemKey(a.channel, m.ThreadTS)
	}
	if m.Edited != nil {
		if at, ok := messageMicro(m.Edited.TS); ok {
			out.ChangedAt, out.Version = microTime(at), m.Edited.TS
		}
	}
	return out
}

func messageMicro(ts string) (int64, bool) {
	if !messageTS.MatchString(ts) {
		return 0, false
	}
	s, f, _ := strings.Cut(ts, ".")
	sec, err := strconv.ParseInt(s, 10, 64)
	frac, ferr := strconv.ParseInt(f, 10, 64)
	return sec*1_000_000 + frac, err == nil && ferr == nil
}
func boundary(at time.Time) int64 {
	return max(0, at.Unix()*1_000_000+int64((at.Nanosecond()+999)/1000))
}
func microTime(at int64) time.Time { return time.Unix(at/1_000_000, at%1_000_000*1000).UTC() }
func slackStamp(at int64) string {
	frac := strconv.FormatInt(at%1_000_000+1_000_000, 10)[1:]
	return strconv.FormatInt(at/1_000_000, 10) + "." + frac
}
