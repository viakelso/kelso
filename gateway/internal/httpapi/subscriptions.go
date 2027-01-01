package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// Subscriptions and delivery (docs/design/23-events-and-watches.md, Subscriptions and delivery). The handlers translate
// between the API and core.SubscriptionStore, which checks who may see what: another chain's subscription is not_found
// everywhere.

// Bounds of the events routes (OpenAPI: limit ≤ 500, wait ≤ 60 s).
const (
	maxEventsLimit = 500
	maxEventsWait  = 60
)

// SSE timing: a heartbeat comment every SSEHeartbeat keeps proxies open; a write that a reader doesn't take within
// SSEWriteBound ends the stream (a slow reader resumes from its cursor).
var (
	SSEHeartbeat  = 15 * time.Second
	SSEWriteBound = 30 * time.Second
)

// The timings the stream uses (tests shorten them).
var (
	sseHeartbeat  = SSEHeartbeat
	sseWriteBound = SSEWriteBound
)

func (s *Server) subscriptions() (core.SubscriptionStore, error) {
	if s.cfg.Subscriptions == nil {
		return nil, unavailable("subscriptions")
	}
	return s.cfg.Subscriptions, nil
}

func genSubscription(sub core.Subscription) gen.Subscription {
	types := sub.SystemTypes
	if types == nil {
		types = []string{}
	}
	w, u, d, st := sub.Watches, sub.Unacked, sub.DeadLetters, sub.Streaming
	return gen.Subscription{Id: string(sub.ID), Name: nonEmpty(sub.Name), Content: gen.SubscriptionContent(sub.Content),
		SystemTypes: types, TtlS: int(sub.TTL / time.Second), CreatedAt: sub.CreatedAt, Watches: &w, Unacked: &u,
		DeadLetters: &d, Streaming: &st, Owner: nonEmpty(string(sub.Root)), App: appOfSubscription(sub)}
}

// appOfSubscription is the registered app in the creating chain: the recorded one, else the owner's client when
// that is an app (rows from before the app was recorded). kelso's own clients and PATs name none.
func appOfSubscription(sub core.Subscription) *string {
	if sub.App != "" {
		a := string(sub.App)
		return &a
	}
	if !strings.HasPrefix(sub.Client, string(ids.PrefixApp)) {
		return nil
	}
	c := sub.Client
	return &c
}

// ListSubscriptions lists the caller's subscriptions (an admin: every subscription's metadata).
func (s *Server) ListSubscriptions(ctx context.Context, req gen.ListSubscriptionsRequestObject) (gen.ListSubscriptionsResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit := 0
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	page, err := subs.List(ctx, p, limit, str(req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.SubscriptionPage{Items: make([]gen.Subscription, 0, len(page.Items))}
	out.Next, out.Complete = nextOf(page.Next)
	for _, sub := range page.Items {
		out.Items = append(out.Items, genSubscription(sub))
	}
	return gen.ListSubscriptions200JSONResponse(out), nil
}

// CreateSubscription creates a subscription owned by the caller's chain.
func (s *Server) CreateSubscription(ctx context.Context, req gen.CreateSubscriptionRequestObject) (gen.CreateSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	r := core.SubscriptionRequest{Name: str(req.Body.Name)}
	if req.Body.Content != nil {
		if !req.Body.Content.Valid() {
			return nil, kelso.New(problem.InvalidInput, "content")
		}
		r.Content = core.SubscriptionContent(*req.Body.Content)
	}
	if req.Body.SystemTypes != nil {
		r.SystemTypes = *req.Body.SystemTypes
	}
	if req.Body.TtlS != nil {
		if *req.Body.TtlS <= 0 {
			return nil, kelso.New(problem.InvalidInput, "ttl_s")
		}
		r.TTL = time.Duration(*req.Body.TtlS) * time.Second
	}
	var sub core.Subscription
	err = s.idempotentCreate(ctx, p, req.Params.IdempotencyKey, "createSubscription", req.Body,
		func(id string) replayMeta { return replayMeta{Subscription: id} },
		func(id string) (err error) {
			sub, err = subs.Get(ctx, p, core.SubscriptionID(id))
			return err
		},
		func(created func(context.Context, *store.Queries, string) error) (err error) {
			r.Created = created
			sub, err = subs.Create(ctx, p, r)
			return err
		})
	if err != nil {
		return nil, err
	}
	return gen.CreateSubscription201JSONResponse(genSubscription(sub)), nil
}

// GetSubscription returns a subscription's metadata.
func (s *Server) GetSubscription(ctx context.Context, req gen.GetSubscriptionRequestObject) (gen.GetSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	sub, err := subs.Get(ctx, p, core.SubscriptionID(req.Subscription))
	if err != nil {
		return nil, err
	}
	return gen.GetSubscription200JSONResponse(genSubscription(sub)), nil
}

// UpdateSubscription changes a subscription's name, system types or TTL.
func (s *Server) UpdateSubscription(ctx context.Context, req gen.UpdateSubscriptionRequestObject) (gen.UpdateSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	patch := core.SubscriptionPatch{Name: req.Body.Name}
	if req.Body.SystemTypes != nil {
		patch.SystemTypes = *req.Body.SystemTypes
		if patch.SystemTypes == nil {
			patch.SystemTypes = []string{}
		}
	}
	if req.Body.TtlS != nil {
		if *req.Body.TtlS <= 0 {
			return nil, kelso.New(problem.InvalidInput, "ttl_s")
		}
		ttl := time.Duration(*req.Body.TtlS) * time.Second
		patch.TTL = &ttl
	}
	sub, err := subs.Update(ctx, p, core.SubscriptionID(req.Subscription), patch)
	if err != nil {
		return nil, err
	}
	return gen.UpdateSubscription200JSONResponse(genSubscription(sub)), nil
}

// DeleteSubscription deletes a subscription and its queued events (the owner, or an admin).
func (s *Server) DeleteSubscription(ctx context.Context, req gen.DeleteSubscriptionRequestObject) (gen.DeleteSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := subs.Delete(ctx, p, core.SubscriptionID(req.Subscription)); err != nil {
		return nil, err
	}
	return gen.DeleteSubscription204Response{}, nil
}

// eventPageResponse writes an event page with the events as the store returned them, byte for byte: decoding
// them into gen.Event and encoding again would turn large numbers in items into floats.
type eventPageResponse struct {
	page core.EventPage
}

func (r eventPageResponse) VisitListSubscriptionEventsResponse(w http.ResponseWriter) error {
	var buf bytes.Buffer
	buf.WriteString(`{"events":[`)
	for i, e := range r.page.Events {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := json.Compact(&buf, e); err != nil {
			return err
		}
	}
	buf.WriteString(`],"more":`)
	if r.page.More {
		buf.WriteString("true")
	} else {
		buf.WriteString("false")
	}
	if r.page.Cursor != "" {
		c, err := json.Marshal(r.page.Cursor)
		if err != nil {
			return err
		}
		buf.WriteString(`,"cursor":`)
		buf.Write(c)
	}
	if len(r.page.HeldBack) > 0 {
		back := make([]gen.EventsHeldBack, len(r.page.HeldBack))
		for i, h := range r.page.HeldBack {
			back[i] = gen.EventsHeldBack{Source: string(h.Source), Code: string(h.Code), Detail: h.Detail}
		}
		b, err := json.Marshal(back)
		if err != nil {
			return err
		}
		buf.WriteString(`,"held_back":`)
		buf.Write(b)
	}
	buf.WriteByte('}')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err := buf.WriteTo(w)
	return err
}

// ListSubscriptionEvents is a pull or, with wait, a long-poll (23 Pull and long-poll).
func (s *Server) ListSubscriptionEvents(ctx context.Context, req gen.ListSubscriptionEventsRequestObject) (gen.ListSubscriptionEventsResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit, wait := 0, 0
	if l := req.Params.Limit; l != nil {
		if *l < 1 || *l > maxEventsLimit {
			return nil, kelso.New(problem.InvalidInput, "limit")
		}
		limit = *l
	}
	if wt := req.Params.Wait; wt != nil {
		if *wt < 0 || *wt > maxEventsWait {
			return nil, kelso.New(problem.InvalidInput, "wait")
		}
		wait = *wt
	}
	page, err := subs.Read(ctx, p, core.SubscriptionID(req.Subscription), str(req.Params.After), limit,
		time.Duration(wait)*time.Second)
	if err != nil {
		return nil, err
	}
	return eventPageResponse{page}, nil
}

// AckSubscription acknowledges every event up to a cursor.
func (s *Server) AckSubscription(ctx context.Context, req gen.AckSubscriptionRequestObject) (gen.AckSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Cursor == "" {
		return nil, kelso.New(problem.InvalidInput, "cursor")
	}
	if err := subs.Ack(ctx, p, core.SubscriptionID(req.Subscription), req.Body.Cursor); err != nil {
		return nil, err
	}
	return gen.AckSubscription204Response{}, nil
}

// ListDeadLetters lists the events moved out of the queue after too many deliveries (metadata only).
func (s *Server) ListDeadLetters(ctx context.Context, req gen.ListDeadLettersRequestObject) (gen.ListDeadLettersResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit := 0
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	page, err := subs.DeadLetters(ctx, p, core.SubscriptionID(req.Subscription), limit, str(req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.DeadLetterPage{Items: make([]gen.DeadLetter, 0, len(page.Items))}
	out.Next, out.Complete = nextOf(page.Next)
	for _, d := range page.Items {
		out.Items = append(out.Items, gen.DeadLetter{Event: d.Event, Type: d.Type, Deliveries: d.Deliveries,
			DeadAt: d.DeadAt, Source: nonEmpty(string(d.Source))})
	}
	return gen.ListDeadLetters200JSONResponse(out), nil
}

// StreamSubscription is the subscription's SSE stream (23 Server-sent events): each event as "event: event" with
// the subscription cursor as its id, a heartbeat comment every SSEHeartbeat, and "event: replaced" when a newer
// stream takes over. Errors before the stream opens are problems as usual; after it, the stream ends with
// "event: error" carrying the problem.
func (s *Server) StreamSubscription(ctx context.Context, req gen.StreamSubscriptionRequestObject) (gen.StreamSubscriptionResponseObject, error) {
	subs, err := s.subscriptions()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ackOnResume := false
	if a := req.Params.Ack; a != nil {
		if !a.Valid() {
			return nil, kelso.New(problem.InvalidInput, "ack")
		}
		ackOnResume = *a == gen.OnResume
	}
	st, err := subs.Stream(ctx, p, core.SubscriptionID(req.Subscription), str(req.Params.LastEventID), ackOnResume)
	if err != nil {
		return nil, err
	}
	ri := info(ctx)
	h := ri.header
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	var rc *http.ResponseController
	if ri.w != nil {
		rc = http.NewResponseController(ri.w)
	}
	pr, pw := io.Pipe()
	go s.pumpSSE(ctx, st, pw)
	return gen.StreamSubscription200TexteventStreamResponse{Body: &sseBody{pr: pr, rc: rc}}, nil
}

// sseBody is the stream's response body: the generated response reads it and writes each read to the connection,
// all on the handler's goroutine. It bounds each of those writes with a write deadline of sseWriteBound, set when a
// read returns bytes and cleared when the next read starts (an idle stream has no deadline running), so a reader that
// stops taking bytes ends the write and the handler. The deadline is set here and nowhere else: a ResponseController
// may only be used while the handler runs, and the pump goroutine can't know when it returned.
type sseBody struct {
	pr *io.PipeReader
	rc *http.ResponseController // nil: no deadlines (not every writer supports them)
}

func (b *sseBody) Read(p []byte) (int, error) {
	if b.rc != nil {
		_ = b.rc.SetWriteDeadline(time.Time{})
	}
	n, err := b.pr.Read(p)
	if n > 0 && b.rc != nil {
		_ = b.rc.SetWriteDeadline(time.Now().Add(sseWriteBound))
	}
	return n, err
}

// Close is called when the handler returns: the pump's next write fails and it ends.
func (b *sseBody) Close() error {
	if b.rc != nil {
		_ = b.rc.SetWriteDeadline(time.Time{})
	}
	return b.pr.Close()
}

// errSlowReader ends a stream whose reader doesn't take a write within SSEWriteBound.
var errSlowReader = errors.New("httpapi: slow SSE reader")

// pumpSSE writes the stream's events into pw until the stream ends, the request ends or the reader is too slow.
// The response body (sseBody) is the pipe's reader; the pump never touches the response itself.
func (s *Server) pumpSSE(ctx context.Context, st core.EventStream, pw *io.PipeWriter) {
	defer func() { _ = st.Close() }()
	end := func(err error) { _ = pw.CloseWithError(err) }
	// A write the body doesn't take within sseWriteBound (the handler is stuck writing to a slow connection, or gone)
	// ends the stream.
	write := func(b []byte) error {
		t := time.AfterFunc(sseWriteBound, func() { _ = pw.CloseWithError(errSlowReader) })
		defer t.Stop()
		_, err := pw.Write(b)
		return err
	}
	if err := write([]byte(": stream\nretry: 3000\n\n")); err != nil {
		end(err)
		return
	}
	for {
		// An empty write returns once the reader is back for more. Only then is an event taken from the stream: one taken
		// before would wait here, past the time for which the stream may hand it out.
		if err := write(nil); err != nil {
			end(err)
			return
		}
		nctx, cancel := context.WithTimeout(ctx, sseHeartbeat)
		d, err := st.Next(nctx)
		cancel()
		var frame []byte
		switch {
		case err == nil:
			var buf bytes.Buffer
			buf.WriteString("id: ")
			buf.WriteString(d.Cursor) // base64url: no newline can occur
			buf.WriteString("\nevent: event\ndata: ")
			if cerr := json.Compact(&buf, d.Event); cerr != nil { // compact JSON has no raw newline
				s.cfg.Log.Error("sse: event is not JSON")
				end(cerr)
				return
			}
			buf.WriteString("\n\n")
			frame = buf.Bytes()
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			frame = []byte(": heartbeat\n\n")
		case errors.Is(err, core.ErrStreamReplaced):
			_ = write([]byte("event: replaced\ndata: {}\n\n"))
			end(nil)
			return
		case ctx.Err() != nil:
			// The client went away: the 200 is already sent, so end the body cleanly rather than hand the generated
			// copy an error it would answer with a second status.
			end(nil)
			return
		default:
			pb, _ := json.Marshal(problemOf(err))
			if kelso.CodeOf(err) == problem.Internal || kelso.CodeOf(err) == "" {
				s.cfg.Log.Error("sse: stream failed", "err", err)
			}
			_ = write(append(append([]byte("event: error\ndata: "), pb...), "\n\n"...))
			end(nil)
			return
		}
		if err := write(frame); err != nil {
			end(err)
			return
		}
	}
}
