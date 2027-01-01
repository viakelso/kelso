package httpapi

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// Watch routes (docs/design/23-events-and-watches.md, Watches) over Config.Watches. Without it each answers internal
// ("not available in this build"), as for every optional port that isn't wired. The service decides who sees what: a
// watch of another chain is not_found, admins with admin:connections see metadata.

func genWatch(w core.Watch) gen.Watch {
	out := gen.Watch{Id: string(w.ID), Connection: string(w.Connection), Kind: w.Kind, Events: w.Events,
		Subscription: string(w.Subscription), Status: gen.WatchStatus(w.Status), Owner: string(w.Owner),
		CreatedAt: w.CreatedAt, Use: gen.Use(w.Use)}
	if out.Events == nil {
		out.Events = []string{}
	}
	if w.Args != nil {
		a := gen.JSONObject(w.Args)
		out.Args = &a
	}
	if w.CapS > 0 {
		c := w.CapS
		out.CapS = &c
	}
	if w.PausedReason != "" {
		r := gen.WatchPausedReason(w.PausedReason)
		out.PausedReason = &r
	}
	if w.SourceStatus != "" {
		s := gen.WatchSourceStatus(w.SourceStatus)
		out.SourceStatus = &s
	}
	out.App = nonEmpty(string(w.App))
	if w.CadenceMaxS > 0 {
		out.Cadence = &struct {
			MaxS int `json:"max_s"`
			MinS int `json:"min_s"`
		}{MaxS: w.CadenceMaxS, MinS: w.CadenceMinS}
	}
	if w.ExpectedLatencyS > 0 {
		l := w.ExpectedLatencyS
		out.ExpectedLatencyS = &l
	}
	out.SourceReason = nonEmpty(w.SourceReason)
	if w.MaxLatencyS > 0 {
		l := w.MaxLatencyS
		out.MaxLatencyS = &l
	}
	if w.BudgetSharedConnections > 1 {
		n := w.BudgetSharedConnections
		out.BudgetSharedConnections = &n
	}
	if !w.LastBatchAt.IsZero() {
		t := w.LastBatchAt.UTC()
		out.LastBatchAt = &t
	}
	if !w.LastGapAt.IsZero() {
		t := w.LastGapAt.UTC()
		out.LastGapAt = &t
	}
	if !w.CoveringSince.IsZero() {
		t := w.CoveringSince.UTC()
		out.CoveringSince = &t
	}
	return out
}

// watches returns the principal and the watch service, or the error of a build without one.
func (s *Server) watches(ctx context.Context) (core.Principal, core.WatchService, error) {
	if s.cfg.Watches == nil {
		return core.Principal{}, nil, unavailable("watches")
	}
	p, err := principal(ctx)
	return p, s.cfg.Watches, err
}

// ListWatchKinds lists the watch kinds of a connection the caller may watch.
func (s *Server) ListWatchKinds(ctx context.Context, req gen.ListWatchKindsRequestObject) (gen.ListWatchKindsResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	kinds, err := ws.Kinds(ctx, p, req.Connection)
	if err != nil {
		return nil, err
	}
	out := gen.WatchKindList{Items: make([]gen.WatchKind, 0, len(kinds))}
	for _, k := range kinds {
		g := gen.WatchKind{Kind: k.Kind, Op: k.Op}
		g.Cadence.MinS, g.Cadence.MaxS = k.MinS, k.MaxS
		g.Events = make(map[string]struct {
			CapS  int              `json:"cap_s"`
			Class gen.LatencyClass `json:"class"`
		}, len(k.Events))
		for t, ec := range k.Events {
			g.Events[t] = struct {
				CapS  int              `json:"cap_s"`
				Class gen.LatencyClass `json:"class"`
			}{CapS: ec.CapS, Class: gen.LatencyClass(ec.Class)}
		}
		if k.Streamed {
			st := true
			g.Streamed = &st
		}
		if len(k.Args) > 0 {
			schema, err := into[gen.JSONObject](k.Args)
			if err == nil {
				g.ArgsSchema = &schema
			}
		}
		if sj := k.Subject; sj != nil {
			g.Subject = &gen.WatchKindSubject{Id: sj.ID, Args: &sj.Args, Ops: &sj.Ops}
		}
		out.Items = append(out.Items, g)
	}
	return gen.ListWatchKinds200JSONResponse(out), nil
}

// ListWatches lists the caller's watches (an admin's: every watch's metadata).
func (s *Server) ListWatches(ctx context.Context, req gen.ListWatchesRequestObject) (gen.ListWatchesResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	f := core.WatchFilter{Cursor: str(req.Params.Cursor)}
	if req.Params.Limit != nil {
		f.Limit = *req.Params.Limit
	}
	if req.Params.Subscription != nil {
		f.Subscription = core.SubscriptionID(*req.Params.Subscription)
	}
	page, err := ws.List(ctx, p, f)
	if err != nil {
		return nil, err
	}
	out := gen.WatchPage{Items: make([]gen.Watch, 0, len(page.Items)), Complete: page.Complete}
	if page.Next != "" {
		n := page.Next
		out.Next = &n
	}
	for _, w := range page.Items {
		out.Items = append(out.Items, genWatch(w))
	}
	return gen.ListWatches200JSONResponse(out), nil
}

// CreateWatch creates a watch for the caller's chain: only an allow of policy for the kind's read op creates it.
func (s *Server) CreateWatch(ctx context.Context, req gen.CreateWatchRequestObject) (gen.CreateWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	r := core.WatchRequest{Connection: req.Body.Connection, Kind: req.Body.Kind, Events: req.Body.Events,
		Subscription: core.SubscriptionID(req.Body.Subscription)}
	if req.Body.MaxLatencyS != nil {
		r.MaxLatencyS = *req.Body.MaxLatencyS
	}
	if req.Body.Args != nil {
		r.Args = map[string]any(*req.Body.Args)
	}
	var w core.Watch
	err = s.idempotentCreate(ctx, p, req.Params.IdempotencyKey, "createWatch", req.Body,
		func(id string) replayMeta { return replayMeta{Watch: id} },
		func(id string) (err error) {
			w, err = ws.Get(ctx, p, core.WatchID(id))
			return err
		},
		func(created func(context.Context, *store.Queries, string) error) (err error) {
			r.Created = created
			w, err = ws.Create(ctx, p, r)
			return err
		})
	if err != nil {
		return nil, err
	}
	return gen.CreateWatch201JSONResponse(genWatch(w)), nil
}

// GetWatch shows a watch.
func (s *Server) GetWatch(ctx context.Context, req gen.GetWatchRequestObject) (gen.GetWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	w, err := ws.Get(ctx, p, core.WatchID(req.Watch))
	if err != nil {
		return nil, err
	}
	return gen.GetWatch200JSONResponse(genWatch(w)), nil
}

// UpdateWatch changes a watch's events or subscription.
func (s *Server) UpdateWatch(ctx context.Context, req gen.UpdateWatchRequestObject) (gen.UpdateWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	var patch core.WatchPatch
	if req.Body.Events != nil {
		patch.Events = *req.Body.Events
	}
	if req.Body.Subscription != nil {
		sub := core.SubscriptionID(*req.Body.Subscription)
		patch.Subscription = &sub
	}
	patch.MaxLatencyS = req.Body.MaxLatencyS
	w, err := ws.Update(ctx, p, core.WatchID(req.Watch), patch)
	if err != nil {
		return nil, err
	}
	return gen.UpdateWatch200JSONResponse(genWatch(w)), nil
}

// DeleteWatch deletes a watch.
func (s *Server) DeleteWatch(ctx context.Context, req gen.DeleteWatchRequestObject) (gen.DeleteWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	if err := ws.Delete(ctx, p, core.WatchID(req.Watch)); err != nil {
		return nil, err
	}
	return gen.DeleteWatch204Response{}, nil
}

// PauseWatch pauses a watch.
func (s *Server) PauseWatch(ctx context.Context, req gen.PauseWatchRequestObject) (gen.PauseWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	w, err := ws.Pause(ctx, p, core.WatchID(req.Watch))
	if err != nil {
		return nil, err
	}
	return gen.PauseWatch200JSONResponse(genWatch(w)), nil
}

// ResumeWatch resumes a watch after evaluating policy again.
func (s *Server) ResumeWatch(ctx context.Context, req gen.ResumeWatchRequestObject) (gen.ResumeWatchResponseObject, error) {
	p, ws, err := s.watches(ctx)
	if err != nil {
		return nil, err
	}
	w, err := ws.Resume(ctx, p, core.WatchID(req.Watch))
	if err != nil {
		return nil, err
	}
	return gen.ResumeWatch200JSONResponse(genWatch(w)), nil
}
