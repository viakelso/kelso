package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
	kevents "viakelso.com/kelso/sdk/go/events"
)

// Reading a subscription (docs/design/23-events-and-watches.md, Pull and long-poll; Server-sent events). Delivery
// is at least once: an event stays queued until it is acknowledged, and reading it raises the reading session's
// taint to the event's.

func init() {
	subArg := []argv.Arg{{Name: "subscription", Required: true}}
	register(&command{
		name: "events list",
		summary: "Read one page of a subscription's events, oldest unacknowledged first (nothing is acknowledged; " +
			"each read counts as a delivery, and an event delivered 50 times moves to the dead letters)",
		examples: []string{
			"kelso events list sub_…",
			"kelso events list sub_… --after cur_… --limit 50 --wait 30 --json",
		},
		spec: argv.Spec{Args: subArg, Flags: []argv.Flag{
			{Name: "after", Kind: argv.String, Help: "the cursor of the last page you processed"},
			{Name: "limit", Kind: argv.Int, Help: "the most events to return, 1 to 500 (default 100)"},
			{Name: "wait", Kind: argv.Int, Help: "seconds to wait for an event when there is none, up to 60 (default 0)"},
		}},
		run: runEventsList,
	})
	register(&command{
		name:     "events ack",
		summary:  "Acknowledge every event up to a cursor; acknowledged events are deleted",
		examples: []string{"kelso events ack sub_… cur_…", "kelso events ack sub_… cur_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "subscription", Required: true}, {Name: "cursor", Required: true}}},
		run:      runEventsAck,
	})
	register(&command{
		name: "events tail",
		summary: "Follow a subscription's events as they arrive, one per line; reconnects by itself and acknowledges " +
			"only with --ack. Without --ack it peeks by long-poll, which leaves the subscription's stream to its " +
			"consumer, but each read still counts as a delivery (an event delivered 50 times moves to the dead letters)",
		examples: []string{
			"kelso events tail sub_… --count 10",
			"kelso events tail sub_… --ack --json",
			"kelso events tail sub_… --count 10 --for 5m --ack --pull",
		},
		spec: argv.Spec{Args: subArg, Flags: []argv.Flag{
			{Name: "ack", Kind: argv.Bool, Help: "acknowledge each event once it is printed, as the subscription's " +
				"consumer (default: leave them queued); reads a server-sent event stream unless --pull"},
			{Name: "pull", Kind: argv.Bool, Help: "long-poll (the default without --ack)"},
			{Name: "stream", Kind: argv.Bool, Help: "read the server-sent event stream (the default with --ack); a " +
				"subscription has one stream, so this replaces the stream of any consumer reading it"},
			{Name: "count", Kind: argv.Int, Help: "stop after this many events (with --ack, exactly these are acknowledged)"},
			{Name: "for", Kind: argv.String, Help: "stop after this long, e.g. 10m"},
		}},
		run: runEventsTail,
	})
	register(&command{
		name:     "events dead-letters",
		summary:  "List events moved out of a subscription after 50 deliveries (ids and types only)",
		examples: []string{"kelso events dead-letters sub_…", "kelso events dead-letters sub_… --json"},
		spec:     argv.Spec{Args: subArg},
		run:      runDeadLetters,
	})
}

var eventColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "TYPE", Path: "type"}, {Header: "TIME", Path: "time"},
	{Header: "SUBJECT", Path: "subject.id"}, {Header: "TAINT", Path: "taint"},
}

var deadLetterColumns = []output.Column{
	{Header: "EVENT", Path: "event"}, {Header: "TYPE", Path: "type"}, {Header: "DELIVERIES", Path: "deliveries"},
	{Header: "DEAD AT", Path: "dead_at"}, {Header: "SOURCE", Path: "source"},
}

// eventPage is the events response with each event as the gateway sent it (large numbers stay exact).
type eventPage struct {
	Events []json.RawMessage `json:"events"`
	Cursor string            `json:"cursor,omitempty"`
	More   bool              `json:"more"`
	// HeldBack says of which sources events wait that this sign-in can't have, and why.
	HeldBack []api.EventsHeldBack `json:"held_back,omitempty"`
}

func (inv *invocation) intFlag(name string) (int, bool) {
	v, ok := inv.res.Values[name].(int64)
	if !ok || !inv.res.Set[name] {
		return 0, false
	}
	return int(v), true
}

func runEventsList(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	params := &api.ListSubscriptionEventsParams{}
	if a := inv.str("after"); a != "" {
		if !curID.MatchString(a) {
			return clierr.Usage("cursors look like cur_ and letters, digits, - and _")
		}
		params.After = &a
	}
	if n, ok := inv.intFlag("limit"); ok {
		if n < 1 || n > kevents.MaxLimit {
			return clierr.Usage("--limit takes 1 to 500")
		}
		params.Limit = &n
	}
	if n, ok := inv.intFlag("wait"); ok {
		if n < 0 || n > int(kevents.MaxWait/time.Second) {
			return clierr.Usage("--wait takes 0 to 60 seconds")
		}
		params.Wait = &n
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().ListSubscriptionEventsWithResponse(ctx, id, params)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	var page eventPage
	if err := json.Unmarshal(r.Body, &page); err != nil {
		return clierr.New("internal", clierr.ExitOther, "the gateway sent an unreadable event page", "")
	}
	if page.Events == nil {
		page.Events = []json.RawMessage{}
	}
	if inv.mode == output.JSON {
		return inv.print(page, nil)
	}
	if err := inv.print(page.Events, eventColumns); err != nil {
		return err
	}
	for _, h := range page.HeldBack {
		inv.heldBack(h.Source, h.Detail)
	}
	if page.Cursor != "" {
		inv.note("cursor %s%s; acknowledge with `kelso events ack %s %s`", page.Cursor, moreNote(page.More), id, page.Cursor)
	}
	return nil
}

func (inv *invocation) heldBack(source, why string) {
	inv.note("events of %s are held back: %s", output.Clean(source), output.Clean(why))
}

func moreNote(more bool) string {
	if more {
		return " (more events are waiting)"
	}
	return ""
}

func runEventsAck(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	cur := inv.str("cursor")
	if !curID.MatchString(cur) {
		return clierr.Usage("cursors look like cur_ and letters, digits, - and _")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().AckSubscriptionWithResponse(ctx, id, api.AckRequest{Cursor: cur})
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	return inv.print(map[string]any{"subscription": id, "acked": cur}, nil)
}

// runEventsTail follows a subscription with the SDK's consumer (sdk/go/events): it survives dropped streams and
// gateway restarts and prints each event once it arrives. With --ack it acts as the subscription's consumer: an event
// is acknowledged after it was printed, over the stream unless --pull. Without --ack it peeks: nothing is
// acknowledged, and it long-polls unless --stream, because opening the stream would replace the real consumer's.
// The command ends with exit 0 after --count events, after --for, or when interrupted.
func runEventsTail(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	count, hasCount := inv.intFlag("count")
	if hasCount && count < 1 {
		return clierr.Usage("--count takes a positive number")
	}
	if inv.flag("pull") && inv.flag("stream") {
		return clierr.Usage("--pull and --stream exclude each other")
	}
	var limit time.Duration
	if v := inv.str("for"); v != "" {
		if limit, err = time.ParseDuration(v); err != nil || limit <= 0 {
			return clierr.Usage("--for takes a duration like 90s or 10m")
		}
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	ack := inv.flag("ack")
	opt := kevents.Options{Mode: kevents.LongPoll, NoAck: !ack, Max: count, Sleep: inv.env.Sleep,
		OnRetry: func(err error, d time.Duration) {
			inv.note("events tail: %s; reconnecting in %s", retryReason(err), d.Round(time.Millisecond))
		},
		OnHeldBack: func(held []kevents.HeldBack) {
			for _, h := range held {
				inv.heldBack(h.Source, h.Detail)
			}
		}}
	if inv.flag("stream") || ack && !inv.flag("pull") {
		opt.Mode = kevents.Stream
	}
	c, err := kevents.NewFromClient(s.client, id, opt)
	if err != nil {
		return clierr.Usage(err.Error())
	}
	runCtx := ctx
	if limit > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	// Max ends the run after --count events and acknowledges exactly those (with --ack): a long-poll asks for no
	// more than remain, so no page runs past the count.
	err = c.Run(runCtx, func(_ context.Context, e kevents.Event) error { return inv.printEvent(e) })
	switch {
	case err == nil, runCtx.Err() != nil && errors.Is(err, runCtx.Err()):
		return nil
	case errors.Is(err, kevents.ErrReplaced):
		return clierr.New(string(problem.Conflict), clierr.ExitOther, "another reader opened this subscription's stream",
			"a subscription has one stream at a time; use a subscription per consumer, and peek without --ack or --stream")
	}
	var he *kevents.HandlerError
	if errors.As(err, &he) {
		return he.Err // printing failed (a closed pipe)
	}
	return err
}

// retryReason is a short reason for a reconnect note: the problem code, or the error without request details.
func retryReason(err error) string {
	if p := clierr.From(err); p.Code != "internal" {
		return p.Code
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

// printEvent writes one event: a JSON object on one line (JSON mode), or a line of its id, type, time and subject.
func (inv *invocation) printEvent(e kevents.Event) error {
	var line string
	if inv.mode == output.JSON {
		v, err := output.Normalize(e.Raw)
		if err != nil {
			return err
		}
		b, err := json.Marshal(output.PickFields(v, inv.fields))
		if err != nil {
			return err
		}
		line = string(output.EscapeJSON(b)) // json.Marshal leaves DEL, C1 controls and bidi overrides as they are
	} else {
		var head struct {
			Subject struct {
				ID string `json:"id"`
			} `json:"subject"`
		}
		_ = json.Unmarshal(e.Raw, &head)
		t := ""
		if !e.Time.IsZero() {
			t = e.Time.UTC().Format(time.RFC3339)
		}
		line = strings.Join([]string{t, output.Clean(e.Type), e.ID, output.Clean(head.Subject.ID)}, "  ")
	}
	_, err := io.WriteString(inv.env.Stdout, clierr.Mask(line, inv.secrets...)+"\n")
	return err
}

func runDeadLetters(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListDeadLettersParams{}
	all := []api.DeadLetter{}
	for {
		r, err := s.api().ListDeadLettersWithResponse(ctx, id, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, deadLetterColumns)
}
