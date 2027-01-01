package httpapi

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
)

// The managed workspaces of the calling app (37 Lifecycle).

func (s *Server) managedWorkspaces(ctx context.Context) (core.ManagingCaller, ManagedWorkspaces, error) {
	by, ok := core.ManagingCallerFrom(ctx)
	if !ok {
		return by, nil, kelso.New(problem.Unauthenticated, "")
	}
	if s.cfg.ManagedWorkspaces == nil {
		return by, nil, notWired("managed workspaces")
	}
	return by, s.cfg.ManagedWorkspaces, nil
}

// CreateManagedWorkspace makes a workspace, or answers the one that is there.
func (s *Server) CreateManagedWorkspace(ctx context.Context, req gen.CreateManagedWorkspaceRequestObject) (gen.CreateManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	var c managed.Choice
	if b.Policy != nil {
		c = managedChoice(*b.Policy)
	}
	w, created, history, err := ws.Create(ctx, by, b.ExternalId, c)
	if err != nil {
		return nil, err
	}
	if created {
		return gen.CreateManagedWorkspace202JSONResponse(managedAnswer(w, history)), nil
	}
	return gen.CreateManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// ListManagedWorkspaces lists the app's workspaces.
func (s *Server) ListManagedWorkspaces(ctx context.Context, req gen.ListManagedWorkspacesRequestObject) (gen.ListManagedWorkspacesResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	var f managed.Filter
	if v := req.Params.ExternalId; v != nil {
		if f.ExternalID = *v; f.ExternalID == "" { // it would name every workspace
			return nil, kelso.New(problem.InvalidInput, "external_id")
		}
	}
	if v := req.Params.State; v != nil {
		if f.State = string(*v); !v.Valid() {
			return nil, kelso.New(problem.InvalidInput, "state")
		}
	}
	if v := req.Params.Limit; v != nil {
		f.Limit = *v
	}
	if v := req.Params.Cursor; v != nil {
		if f.After = core.WorkspaceID(*v); ids.Check(ids.PrefixWorkspace, *v) != nil {
			return nil, kelso.New(problem.InvalidInput, "cursor")
		}
	}
	list, more, history, err := ws.List(ctx, by, f)
	if err != nil {
		return nil, err
	}
	out := gen.ListManagedWorkspaces200JSONResponse{Items: make([]gen.ManagedWorkspace, len(list)), Complete: !more, History: history}
	for i, w := range list {
		out.Items[i] = managedWorkspace(w)
	}
	if more {
		out.Next = nonEmpty(string(list[len(list)-1].ID))
	}
	return out, nil
}

// GetManagedWorkspace reads one workspace of the app.
func (s *Server) GetManagedWorkspace(ctx context.Context, req gen.GetManagedWorkspaceRequestObject) (gen.GetManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	w, history, err := ws.Get(ctx, by, core.WorkspaceID(req.Ws))
	if err != nil {
		return nil, err
	}
	return gen.GetManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// UpdateManagedWorkspace changes a workspace's permissions.
func (s *Server) UpdateManagedWorkspace(ctx context.Context, req gen.UpdateManagedWorkspaceRequestObject) (gen.UpdateManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	w, history, err := ws.SetPolicy(ctx, by, core.WorkspaceID(req.Ws), managedChoice(b.Policy))
	if err != nil {
		return nil, err
	}
	return gen.UpdateManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// SuspendManagedWorkspace suspends an active workspace.
func (s *Server) SuspendManagedWorkspace(ctx context.Context, req gen.SuspendManagedWorkspaceRequestObject) (gen.SuspendManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	w, history, err := ws.Suspend(ctx, by, core.WorkspaceID(req.Ws))
	if err != nil {
		return nil, err
	}
	return gen.SuspendManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// ResumeManagedWorkspace lifts the app's own suspension.
func (s *Server) ResumeManagedWorkspace(ctx context.Context, req gen.ResumeManagedWorkspaceRequestObject) (gen.ResumeManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	w, history, err := ws.Resume(ctx, by, core.WorkspaceID(req.Ws))
	if err != nil {
		return nil, err
	}
	return gen.ResumeManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// RestoreManagedWorkspace takes back the app's own deletion.
func (s *Server) RestoreManagedWorkspace(ctx context.Context, req gen.RestoreManagedWorkspaceRequestObject) (gen.RestoreManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	w, history, err := ws.Restore(ctx, by, core.WorkspaceID(req.Ws))
	if err != nil {
		return nil, err
	}
	return gen.RestoreManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
}

// DeleteManagedWorkspace deletes a workspace, or answers the proof of one that is deleted.
func (s *Server) DeleteManagedWorkspace(ctx context.Context, req gen.DeleteManagedWorkspaceRequestObject) (gen.DeleteManagedWorkspaceResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if g := req.Params.Grace; g != nil && !g.Valid() {
		return nil, kelso.New(problem.InvalidInput, "grace")
	}
	w, history, err := ws.Delete(ctx, by, core.WorkspaceID(req.Ws), req.Params.Grace != nil)
	if err != nil {
		return nil, err
	}
	if w.State == "deleted" {
		return gen.DeleteManagedWorkspace200JSONResponse(managedAnswer(w, history)), nil
	}
	return gen.DeleteManagedWorkspace202JSONResponse(managedAnswer(w, history)), nil
}

func managedChoice(p gen.ManagedPolicy) managed.Choice {
	of := func(v *gen.Permission) core.Outcome {
		if v == nil {
			return ""
		}
		return core.Outcome(*v)
	}
	c := managed.Choice{Loosest: managed.Loosest{Read: of(p.Read), Write: of(p.Write), Outward: of(p.Outward), HighRisk: of(p.HighRisk)}}
	if p.Shortcut != nil {
		c.Shortcut = string(*p.Shortcut)
	}
	return c
}

func managedWorkspace(w managed.Workspace) gen.ManagedWorkspace {
	out := gen.ManagedWorkspace{Id: string(w.ID), ExternalId: nonEmpty(w.ExternalID), State: gen.ManagedWorkspaceState(w.State),
		CreatedAt: w.Created, RestorableUntil: w.RestorableUntil, RowsRemovedAt: w.RowsRemoved, Policy: gen.ManagedPolicyView{Read: gen.Permission(w.Policy.Read),
			Write: gen.Permission(w.Policy.Write), Outward: gen.Permission(w.Policy.Outward), HighRisk: gen.Permission(w.Policy.HighRisk)}}
	if w.Delayed {
		out.CreationDelayed = &w.Delayed
	}
	if w.SuspendedBy != "" {
		by := gen.ManagedWorkspaceSuspendedBy(w.SuspendedBy)
		out.SuspendedBy = &by
	}
	if w.DeletedBy != "" {
		by := gen.ManagedWorkspaceDeletedBy(w.DeletedBy)
		out.DeletedBy = &by
	}
	return out
}

func managedAnswer(w managed.Workspace, history string) gen.ManagedWorkspaceAnswer {
	m := managedWorkspace(w)
	return gen.ManagedWorkspaceAnswer{Id: m.Id, ExternalId: m.ExternalId, State: m.State, CreatedAt: m.CreatedAt,
		RestorableUntil: m.RestorableUntil, RowsRemovedAt: m.RowsRemovedAt, Policy: m.Policy, CreationDelayed: m.CreationDelayed, History: history,
		SuspendedBy: (*gen.ManagedWorkspaceAnswerSuspendedBy)(m.SuspendedBy), DeletedBy: (*gen.ManagedWorkspaceAnswerDeletedBy)(m.DeletedBy)}
}
