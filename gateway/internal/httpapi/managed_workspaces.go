package httpapi

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/idempotency"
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
		return gen.CreateManagedWorkspace202JSONResponse(s.managedAnswer(w, history)), nil
	}
	return gen.CreateManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
		out.Items[i] = s.managedWorkspace(w)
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
	return gen.GetManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
	return gen.UpdateManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
	return gen.SuspendManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
	return gen.ResumeManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
	return gen.RestoreManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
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
		return gen.DeleteManagedWorkspace200JSONResponse(s.managedAnswer(w, history)), nil
	}
	return gen.DeleteManagedWorkspace202JSONResponse(s.managedAnswer(w, history)), nil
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

func (s *Server) managedWorkspace(w managed.Workspace) gen.ManagedWorkspace {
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
	if w.Credentials != "" {
		is := gen.ManagedWorkspaceCredentials(w.Credentials)
		out.Credentials = &is
	}
	if w.ServiceAccess != nil {
		services := make([]gen.ServiceAccess, len(w.ServiceAccess))
		for i, access := range w.ServiceAccess {
			services[i] = gen.ServiceAccess{Service: access.Service, NotEnded: access.NotEnded, Ended: access.Ended, NotKnown: access.NotKnown, Page: access.Page, Instructions: access.Instructions}
		}
		out.ServiceAccess = &services
	}
	if w.CredentialsGone != nil {
		out.CredentialsDestroyedAt, out.BackupDays = w.CredentialsGone, s.cfg.BackupDays
	}
	if w.RowsRemoved != nil && s.cfg.BackupDays != nil {
		last := *w.RowsRemoved // a backup made until then can have something of it
		if w.LogStays.After(last) {
			last = w.LogStays
		}
		until := last.Add(time.Duration(*s.cfg.BackupDays) * 24 * time.Hour)
		out.BackupsUntil = &until
	}
	return out
}

func (s *Server) managedAnswer(w managed.Workspace, history string) gen.ManagedWorkspaceAnswer {
	m := s.managedWorkspace(w)
	out := gen.ManagedWorkspaceAnswer{Id: m.Id, ExternalId: m.ExternalId, State: m.State, CreatedAt: m.CreatedAt,
		RestorableUntil: m.RestorableUntil, RowsRemovedAt: m.RowsRemovedAt, Policy: m.Policy, CreationDelayed: m.CreationDelayed, History: history,
		SuspendedBy: (*gen.ManagedWorkspaceAnswerSuspendedBy)(m.SuspendedBy), DeletedBy: (*gen.ManagedWorkspaceAnswerDeletedBy)(m.DeletedBy),
		Credentials: (*gen.ManagedWorkspaceAnswerCredentials)(m.Credentials), CredentialsDestroyedAt: m.CredentialsDestroyedAt, ServiceAccess: m.ServiceAccess, BackupDays: m.BackupDays, BackupsUntil: m.BackupsUntil}
	out.ScheduledLeft = scheduledLeft(w.Scheduled)
	return out
}

// PutManagedUser adds a user, or answers the one who is there.
func (s *Server) PutManagedUser(ctx context.Context, req gen.PutManagedUserRequestObject) (gen.PutManagedUserResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	u, created, err := ws.AddUser(ctx, by, core.WorkspaceID(req.Ws), req.ExternalId)
	if err != nil {
		return nil, err
	}
	if created {
		return gen.PutManagedUser201JSONResponse(managedUser(u)), nil
	}
	return gen.PutManagedUser200JSONResponse(managedUser(u)), nil
}

// GetManagedUser reads a user.
func (s *Server) GetManagedUser(ctx context.Context, req gen.GetManagedUserRequestObject) (gen.GetManagedUserResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	u, err := ws.User(ctx, by, core.WorkspaceID(req.Ws), req.ExternalId)
	if err != nil {
		return nil, err
	}
	return gen.GetManagedUser200JSONResponse(managedUser(u)), nil
}

// DeleteManagedUser removes a user.
func (s *Server) DeleteManagedUser(ctx context.Context, req gen.DeleteManagedUserRequestObject) (gen.DeleteManagedUserResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	u, err := ws.RemoveUser(ctx, by, core.WorkspaceID(req.Ws), req.ExternalId)
	if err != nil {
		return nil, err
	}
	return gen.DeleteManagedUser200JSONResponse(managedUser(u)), nil
}

func managedUser(u core.ExternalUser) gen.ManagedUser {
	out := gen.ManagedUser{Id: string(u.ID), ExternalId: u.ExternalID, CreatedAt: u.Created, RemovedAt: u.Removed}
	if u.Disabled {
		out.Disabled = &u.Disabled
	}
	return out
}

// ListManagedConnections lists the accounts that the workspace's users connected.
func (s *Server) ListManagedConnections(ctx context.Context, req gen.ListManagedConnectionsRequestObject) (gen.ListManagedConnectionsResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	var f core.ManagedConnectionFilter
	if v := req.Params.User; v != nil {
		if f.User = *v; f.User == "" { // it would name everybody
			return nil, kelso.New(problem.InvalidInput, "user")
		}
	}
	if v := req.Params.Limit; v != nil {
		f.Limit = *v
	}
	if v := req.Params.Cursor; v != nil {
		if f.After = core.ConnectionID(*v); ids.Check(ids.PrefixConnection, *v) != nil {
			return nil, kelso.New(problem.InvalidInput, "cursor")
		}
	}
	list, more, err := ws.ListConnections(ctx, by, core.WorkspaceID(req.Ws), f)
	if err != nil {
		return nil, err
	}
	out := gen.ListManagedConnections200JSONResponse{Items: make([]gen.ManagedConnection, len(list)), Complete: !more}
	for i, c := range list {
		out.Items[i] = s.managedConnection(c)
	}
	if more {
		out.Next = nonEmpty(string(list[len(list)-1].ID))
	}
	return out, nil
}

// DeleteManagedConnection disconnects an account.
func (s *Server) DeleteManagedConnection(ctx context.Context, req gen.DeleteManagedConnectionRequestObject) (gen.DeleteManagedConnectionResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if v := req.Params.Wait; v != nil && !v.Valid() {
		return nil, kelso.New(problem.InvalidInput, "wait")
	}
	c, err := ws.Disconnect(ctx, by, core.WorkspaceID(req.Ws), core.ConnectionID(req.Connection), req.Params.Wait != nil)
	if err != nil {
		return nil, err
	}
	if out := s.managedConnection(c); c.State == core.ManagedDestroyed && c.Confirmed {
		return gen.DeleteManagedConnection200JSONResponse(out), nil
	} else {
		return gen.DeleteManagedConnection202JSONResponse(out), nil
	}
}

func (s *Server) managedConnection(c core.ManagedConnection) gen.ManagedConnection {
	out := gen.ManagedConnection{Id: string(c.ID), User: c.User, Connector: c.Connector, State: gen.ManagedConnectionState(c.State), AccountId: c.AccountID,
		AccountIdSteady: c.AccountIDSteady, AccountHost: nonEmpty(c.AccountHost), AccountLabel: c.AccountLabel, Limited: c.Limited, CreatedAt: c.Created,
		DestroyedAt: c.Destroyed, ScheduledLeft: scheduledLeft(c.Scheduled)}
	if c.Health != "" {
		h := gen.ConnectionState(c.Health)
		out.Health = &h
	}
	if c.AgentsNeedSignIn {
		again := gen.SignInAgain
		out.Agents = &again
	}
	if c.State == core.ManagedDestroyed {
		out.BackupDays = s.cfg.BackupDays
	}
	if v := c.ServiceAccess; v != nil {
		out.ServiceAccess = &gen.ManagedServiceAccess{State: gen.ManagedServiceAccessState(v.State), Reason: v.Reason,
			Page: nonEmpty(v.Page), Instructions: nonEmpty(v.Instructions)}
	}
	return out
}

func scheduledLeft(l core.ScheduledLeft) *gen.ScheduledLeft {
	if l.Count == 0 {
		return nil
	}
	out := &gen.ScheduledLeft{Count: l.Count, Items: make([]gen.ScheduledLeftItem, len(l.Items))}
	for i, it := range l.Items {
		out.Items[i] = gen.ScheduledLeftItem{Connection: string(it.Connection), ActsAt: it.ActsAt}
	}
	return out
}

// GetManagedOutcome says what became of a request that the app sent with a user's own token.
func (s *Server) GetManagedOutcome(ctx context.Context, req gen.GetManagedOutcomeRequestObject) (gen.GetManagedOutcomeResponseObject, error) {
	by, ws, err := s.managedWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.Idempotency == nil {
		return nil, unavailable("idempotency keys")
	}
	wsp, user := core.WorkspaceID(req.Ws), core.UserID(req.Params.User)
	if ids.Check(ids.PrefixUser, string(user)) != nil {
		return nil, kelso.New(problem.InvalidInput, "user")
	}
	history, err := ws.MayReadOutcome(ctx, by, wsp)
	if err != nil {
		return nil, err
	}
	e, err := s.cfg.Idempotency.Lookup(ctx, wsp, idempotency.AppScope(user, by.App), req.Params.IdempotencyKey)
	if err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) && ke.Code == problem.NotFound {
			return nil, &kelso.Error{Code: problem.NotFound, Detail: ke.Detail, History: history}
		}
		return nil, err
	}
	o, err := s.outcomeNow(ctx, core.Principal{Workspace: wsp, ID: core.PrincipalID(user), App: string(by.App), ClientID: string(by.App),
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}}, e)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.GetManagedOutcome200JSONResponse{State: gen.ManagedOutcomeState(o.State), Status: (*gen.ManagedOutcomeStatus)(o.Status),
		ReachedService: (*gen.ManagedOutcomeReachedService)(o.ReachedService), Code: o.Code, Call: o.Call, Approval: o.Approval,
		Watch: o.Watch, Subscription: o.Subscription, History: history}, nil
}
