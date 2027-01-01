package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Admin serves connection and broker administration, the connector list and connection reads
// (the routing and admin packages). Its methods are the generated operations: the server authenticates, checks the
// scope and verifies the step-up of the routes that always take one before delegating; the caller is
// core.PrincipalFrom(ctx). OauthCallback is public (the state carries the flow).
type Admin interface {
	OauthCallback(ctx context.Context, req gen.OauthCallbackRequestObject) (gen.OauthCallbackResponseObject, error)
	// OAuthStateBegun reports whether state is one the gateway handed out that still waits for its callback.
	OAuthStateBegun(ctx context.Context, state string) bool
	ListBrokerGroups(ctx context.Context, req gen.ListBrokerGroupsRequestObject) (gen.ListBrokerGroupsResponseObject, error)
	CreateBrokerGroup(ctx context.Context, req gen.CreateBrokerGroupRequestObject) (gen.CreateBrokerGroupResponseObject, error)
	CreateJoinToken(ctx context.Context, req gen.CreateJoinTokenRequestObject) (gen.CreateJoinTokenResponseObject, error)
	ListBrokers(ctx context.Context, req gen.ListBrokersRequestObject) (gen.ListBrokersResponseObject, error)
	GetBroker(ctx context.Context, req gen.GetBrokerRequestObject) (gen.GetBrokerResponseObject, error)
	ApproveBroker(ctx context.Context, req gen.ApproveBrokerRequestObject) (gen.ApproveBrokerResponseObject, error)
	RenameBroker(ctx context.Context, req gen.RenameBrokerRequestObject) (gen.RenameBrokerResponseObject, error)
	MoveBroker(ctx context.Context, req gen.MoveBrokerRequestObject) (gen.MoveBrokerResponseObject, error)
	UpdateBrokerGroup(ctx context.Context, req gen.UpdateBrokerGroupRequestObject) (gen.UpdateBrokerGroupResponseObject, error)
	RevokeBroker(ctx context.Context, req gen.RevokeBrokerRequestObject) (gen.RevokeBrokerResponseObject, error)
	NarrowBrokerSettings(ctx context.Context, req gen.NarrowBrokerSettingsRequestObject) (gen.NarrowBrokerSettingsResponseObject, error)
	CreateBrowserHostToken(ctx context.Context, req gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error)
	ListBrowserHosts(ctx context.Context, req gen.ListBrowserHostsRequestObject) (gen.ListBrowserHostsResponseObject, error)
	GetBrowserHost(ctx context.Context, req gen.GetBrowserHostRequestObject) (gen.GetBrowserHostResponseObject, error)
	ApproveBrowserHost(ctx context.Context, req gen.ApproveBrowserHostRequestObject) (gen.ApproveBrowserHostResponseObject, error)
	PauseBrowserHost(ctx context.Context, req gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error)
	ResumeBrowserHost(ctx context.Context, req gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error)
	WithdrawBrowserHost(ctx context.Context, req gen.WithdrawBrowserHostRequestObject) (gen.WithdrawBrowserHostResponseObject, error)
	GiveUpBrowserHost(ctx context.Context, req gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error)
	CreateConnection(ctx context.Context, req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error)
	NewConnectionScope(ctx context.Context, p core.Principal) (string, error)
	PrepareConnectionConfirmation(ctx context.Context, req gen.PrepareConnectionConfirmationRequestObject) (gen.PrepareConnectionConfirmationResponseObject, error)
	OpenConnectionConfirmationHandOff(ctx context.Context, req gen.OpenConnectionConfirmationHandOffRequestObject) (gen.OpenConnectionConfirmationHandOffResponseObject, error)
	GetConnectionConfirmationHandOff(ctx context.Context, req gen.GetConnectionConfirmationHandOffRequestObject) (gen.GetConnectionConfirmationHandOffResponseObject, error)
	AdoptConnection(ctx context.Context, req gen.AdoptConnectionRequestObject) (gen.AdoptConnectionResponseObject, error)
	RenameConnection(ctx context.Context, req gen.RenameConnectionRequestObject) (gen.RenameConnectionResponseObject, error)
	GetConnectionRefresh(ctx context.Context, req gen.GetConnectionRefreshRequestObject) (gen.GetConnectionRefreshResponseObject, error)
	RefreshConnection(ctx context.Context, req gen.RefreshConnectionRequestObject) (gen.RefreshConnectionResponseObject, error)
	PrepareConnectionRefreshConfirmation(ctx context.Context, req gen.PrepareConnectionRefreshConfirmationRequestObject) (gen.PrepareConnectionRefreshConfirmationResponseObject, error)
	NarrowConnectionCeiling(ctx context.Context, req gen.NarrowConnectionCeilingRequestObject) (gen.NarrowConnectionCeilingResponseObject, error)
	PutConnectionCredential(ctx context.Context, req gen.PutConnectionCredentialRequestObject) (gen.PutConnectionCredentialResponseObject, error)
	DisableConnection(ctx context.Context, req gen.DisableConnectionRequestObject) (gen.DisableConnectionResponseObject, error)
	CheckConnection(ctx context.Context, req gen.CheckConnectionRequestObject) (gen.CheckConnectionResponseObject, error)
	ConnectionHealth // connection_health.go
	BeginConnectionOAuth(ctx context.Context, req gen.BeginConnectionOAuthRequestObject) (gen.BeginConnectionOAuthResponseObject, error)
	GetConnectionOAuthFlow(ctx context.Context, req gen.GetConnectionOAuthFlowRequestObject) (gen.GetConnectionOAuthFlowResponseObject, error)
	RemoveConnection(ctx context.Context, req gen.RemoveConnectionRequestObject) (gen.RemoveConnectionResponseObject, error)
	HeldMail // held_mail.go
	GetSealTarget(ctx context.Context, req gen.GetSealTargetRequestObject) (gen.GetSealTargetResponseObject, error)
	ListConnectors(ctx context.Context, req gen.ListConnectorsRequestObject) (gen.ListConnectorsResponseObject, error)
	ListConnections(ctx context.Context, req gen.ListConnectionsRequestObject) (gen.ListConnectionsResponseObject, error)
	GetConnection(ctx context.Context, req gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error)
	GetWorkspaceSettings(ctx context.Context, req gen.GetWorkspaceSettingsRequestObject) (gen.GetWorkspaceSettingsResponseObject, error)
	UpdateWorkspaceSettings(ctx context.Context, req gen.UpdateWorkspaceSettingsRequestObject) (gen.UpdateWorkspaceSettingsResponseObject, error)
}

// GetWorkspaceSettings delegates to Admin.
func (s *Server) GetWorkspaceSettings(ctx context.Context, req gen.GetWorkspaceSettingsRequestObject) (gen.GetWorkspaceSettingsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetWorkspaceSettings(ctx, req)
}

// UpdateWorkspaceSettings delegates to Admin after the step-up: allowing shared person accounts lets a shared
// connection act with a person's token. A raise of an approval limit held under the two-person rule answers 202
// with the approval.
func (s *Server) UpdateWorkspaceSettings(ctx context.Context, req gen.UpdateWorkspaceSettingsRequestObject) (gen.UpdateWorkspaceSettingsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	out, err := s.cfg.Admin.UpdateWorkspaceSettings(ctx, req)
	if a, ok := heldApproval(err); ok {
		return gen.UpdateWorkspaceSettings202JSONResponse(genApproval(a, nil)), nil
	}
	return out, err
}

// ListBrokerGroups delegates to Admin.
func (s *Server) ListBrokerGroups(ctx context.Context, req gen.ListBrokerGroupsRequestObject) (gen.ListBrokerGroupsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.ListBrokerGroups(ctx, req)
}

// CreateBrokerGroup delegates to Admin.
func (s *Server) CreateBrokerGroup(ctx context.Context, req gen.CreateBrokerGroupRequestObject) (gen.CreateBrokerGroupResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	// Labels are policy inputs: a group created with them needs admin:policy and a step-up, as changing them does.
	if req.Body != nil && req.Body.Labels != nil && len(*req.Body.Labels) > 0 {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		if !p.HasScope(core.ScopeAdminPolicy) {
			return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
		}
		if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
			return nil, err
		}
	}
	return s.cfg.Admin.CreateBrokerGroup(ctx, req)
}

// CreateJoinToken delegates to Admin.
func (s *Server) CreateJoinToken(ctx context.Context, req gen.CreateJoinTokenRequestObject) (gen.CreateJoinTokenResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.CreateJoinToken(ctx, req)
}

// ListBrokers delegates to Admin.
func (s *Server) ListBrokers(ctx context.Context, req gen.ListBrokersRequestObject) (gen.ListBrokersResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.ListBrokers(ctx, req)
}

// GetBroker delegates to Admin.
func (s *Server) GetBroker(ctx context.Context, req gen.GetBrokerRequestObject) (gen.GetBrokerResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetBroker(ctx, req)
}

// RenameBroker delegates to Admin after the step-up.
func (s *Server) RenameBroker(ctx context.Context, req gen.RenameBrokerRequestObject) (gen.RenameBrokerResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.RenameBroker(ctx, req)
}

// MoveBroker delegates to Admin after the step-up: the broker's connections move to the new group with it. Policy then
// sees the new group and its labels for them, so a move also needs admin:policy (03).
func (s *Server) MoveBroker(ctx context.Context, req gen.MoveBrokerRequestObject) (gen.MoveBrokerResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.HasScope(core.ScopeAdminPolicy) {
		return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.MoveBroker(ctx, req)
}

// UpdateBrokerGroup delegates to Admin after the step-up. Policy reads a group's labels and required assurance, so
// changing either also needs admin:policy; a rename alone needs admin:brokers only (03).
func (s *Server) UpdateBrokerGroup(ctx context.Context, req gen.UpdateBrokerGroupRequestObject) (gen.UpdateBrokerGroupResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body != nil && (req.Body.Labels != nil || req.Body.RequiredAssurance != nil) && !p.HasScope(core.ScopeAdminPolicy) {
		return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.UpdateBrokerGroup(ctx, req)
}

// ApproveBroker delegates to Admin.
func (s *Server) ApproveBroker(ctx context.Context, req gen.ApproveBrokerRequestObject) (gen.ApproveBrokerResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.ApproveBroker(ctx, req)
}

// RevokeBroker delegates to Admin after the step-up: a copied web session must not cut brokers off.
func (s *Server) RevokeBroker(ctx context.Context, req gen.RevokeBrokerRequestObject) (gen.RevokeBrokerResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.RevokeBroker(ctx, req)
}

// NarrowBrokerSettings delegates to Admin.
func (s *Server) NarrowBrokerSettings(ctx context.Context, req gen.NarrowBrokerSettingsRequestObject) (gen.NarrowBrokerSettingsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.NarrowBrokerSettings(ctx, req)
}

// CreateConnection verifies the step-up and delegates to Admin.
func (s *Server) CreateConnection(ctx context.Context, req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	// A new connection and its policy entry, or an account attached to one, widen access: a stolen session
	// can't (05 step-up table). An owner confirmation (26) is a fresh assertion over the exact connection record,
	// single-use by its connection id; Admin verifies it as this request's step-up, and the broker verifies it again.
	if req.Body == nil || req.Body.Confirmation == nil {
		// A create that names no scope takes the one the step-up showed.
		ctx, _ = core.WithStepUpShown(ctx)
		if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
			return nil, err
		}
	}
	return s.cfg.Admin.CreateConnection(ctx, req)
}

// PrepareConnectionConfirmation delegates to Admin (session only: it stores nothing and widens nothing).
func (s *Server) PrepareConnectionConfirmation(ctx context.Context, req gen.PrepareConnectionConfirmationRequestObject) (gen.PrepareConnectionConfirmationResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	if _, err := principal(ctx); err != nil {
		return nil, err
	}
	return s.cfg.Admin.PrepareConnectionConfirmation(ctx, req)
}

// OpenConnectionConfirmationHandOff delegates to Admin (28 Owner confirmations from the CLI). It widens nothing by
// itself: the assertion it collects is the owner's confirmation, which the create verifies.
func (s *Server) OpenConnectionConfirmationHandOff(ctx context.Context, req gen.OpenConnectionConfirmationHandOffRequestObject) (gen.OpenConnectionConfirmationHandOffResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	if _, err := principal(ctx); err != nil {
		return nil, err
	}
	return s.cfg.Admin.OpenConnectionConfirmationHandOff(ctx, req)
}

// GetConnectionConfirmationHandOff delegates to Admin: the opener's poll.
func (s *Server) GetConnectionConfirmationHandOff(ctx context.Context, req gen.GetConnectionConfirmationHandOffRequestObject) (gen.GetConnectionConfirmationHandOffResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	if _, err := principal(ctx); err != nil {
		return nil, err
	}
	return s.cfg.Admin.GetConnectionConfirmationHandOff(ctx, req)
}

// AdoptConnection delegates to Admin.
func (s *Server) AdoptConnection(ctx context.Context, req gen.AdoptConnectionRequestObject) (gen.AdoptConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.AdoptConnection(ctx, req)
}

// RenameConnection delegates to Admin after the step-up: a rename moves the connection's policy to the new label.
func (s *Server) RenameConnection(ctx context.Context, req gen.RenameConnectionRequestObject) (gen.RenameConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.RenameConnection(ctx, req)
}

// GetConnectionRefresh delegates to Admin: the plan changes and sends nothing.
func (s *Server) GetConnectionRefresh(ctx context.Context, req gen.GetConnectionRefreshRequestObject) (gen.GetConnectionRefreshResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetConnectionRefresh(ctx, req)
}

// RefreshConnection delegates to Admin after the step-up: the connector's current fence may send the credential
// to more places (09 Connector updates). An owner confirmation (a broker in confirmed mode) is a fresh assertion
// over the exact refreshed record; Admin verifies it as this request's step-up, and the broker verifies it again.
func (s *Server) RefreshConnection(ctx context.Context, req gen.RefreshConnectionRequestObject) (gen.RefreshConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Confirmation == nil {
		if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
			return nil, err
		}
	}
	return s.cfg.Admin.RefreshConnection(ctx, req)
}

// PrepareConnectionRefreshConfirmation delegates to Admin (it stores nothing and widens nothing).
func (s *Server) PrepareConnectionRefreshConfirmation(ctx context.Context, req gen.PrepareConnectionRefreshConfirmationRequestObject) (gen.PrepareConnectionRefreshConfirmationResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	if _, err := principal(ctx); err != nil {
		return nil, err
	}
	return s.cfg.Admin.PrepareConnectionRefreshConfirmation(ctx, req)
}

// NarrowConnectionCeiling delegates to Admin.
func (s *Server) NarrowConnectionCeiling(ctx context.Context, req gen.NarrowConnectionCeilingRequestObject) (gen.NarrowConnectionCeilingResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.NarrowConnectionCeiling(ctx, req)
}

// PutConnectionCredential delegates to Admin.
func (s *Server) PutConnectionCredential(ctx context.Context, req gen.PutConnectionCredentialRequestObject) (gen.PutConnectionCredentialResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.PutConnectionCredential(ctx, req)
}

// CheckConnection delegates to Admin: a probe of the stored credential stores nothing, so it needs no step-up.
func (s *Server) CheckConnection(ctx context.Context, req gen.CheckConnectionRequestObject) (gen.CheckConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.CheckConnection(ctx, req)
}

// DisableConnection delegates to Admin.
func (s *Server) DisableConnection(ctx context.Context, req gen.DisableConnectionRequestObject) (gen.DisableConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.DisableConnection(ctx, req)
}

// BeginConnectionOAuth verifies the step-up and delegates to Admin.
func (s *Server) BeginConnectionOAuth(ctx context.Context, req gen.BeginConnectionOAuthRequestObject) (gen.BeginConnectionOAuthResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	// A new connection and its policy entry, or an account attached to one, widen access: a stolen session
	// can't (05 step-up table).
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.BeginConnectionOAuth(ctx, req)
}

// GetConnectionOAuthFlow delegates to Admin: it reads the outcome of a sign-in the caller began, so it needs no
// step-up.
func (s *Server) GetConnectionOAuthFlow(ctx context.Context, req gen.GetConnectionOAuthFlowRequestObject) (gen.GetConnectionOAuthFlowResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetConnectionOAuthFlow(ctx, req)
}

// RemoveConnection delegates to Admin.
func (s *Server) RemoveConnection(ctx context.Context, req gen.RemoveConnectionRequestObject) (gen.RemoveConnectionResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.RemoveConnection(ctx, req)
}

// GetSealTarget delegates to Admin.
func (s *Server) GetSealTarget(ctx context.Context, req gen.GetSealTargetRequestObject) (gen.GetSealTargetResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetSealTarget(ctx, req)
}

// ListConnectors delegates to Admin, and adds the workspace's permissions for a caller who may create a connection: it
// follows them unless it is given its own, and a member can't read the settings.
func (s *Server) ListConnectors(ctx context.Context, req gen.ListConnectorsRequestObject) (gen.ListConnectorsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	res, err := s.cfg.Admin.ListConnectors(ctx, req)
	if err != nil {
		return nil, err
	}
	list, ok := res.(gen.ListConnectors200JSONResponse)
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !ok || s.cfg.Permissions == nil || !p.HasScope(core.ScopeAdminConnections) && !p.HasScope(core.ScopeAdminPersonalConnections) {
		return res, nil
	}
	v, err := s.cfg.Permissions.Permissions(ctx, p.Workspace, nil, "")
	if err != nil {
		return nil, err
	}
	// Only the named fields are taken: the settings also hold every connection's own, by label.
	var wp gen.WorkspacePermissions
	if err := json.Unmarshal(v.Settings, &wp); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	wp.Shortcut, wp.Marked, wp.Unknown, wp.ToolDefinitions = v.Shortcut, gen.MarkedActions(v.Marked), gen.UnknownRequests(v.Unknown), gen.ToolDefinitions(v.ToolDefinitions)
	wp.Sensitive = gen.SensitiveText(v.Sensitive)
	list.WorkspacePermissions = &wp
	return list, nil
}

// ConnectionReader reads visible connections inside one authenticated workspace.
type ConnectionReader interface {
	ListConnections(context.Context, gen.ListConnectionsRequestObject) (gen.ListConnectionsResponseObject, error)
	GetConnection(context.Context, gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error)
}

func (s *Server) connectionReader(ctx context.Context) (ConnectionReader, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.ConnectionReads != nil {
		return s.cfg.ConnectionReads(p.Workspace)
	}
	if s.cfg.Admin == nil || p.Workspace != s.cfg.Workspace {
		return nil, unavailable("connection reads")
	}
	return s.cfg.Admin, nil
}

// ListConnections delegates to Admin.
func (s *Server) ListConnections(ctx context.Context, req gen.ListConnectionsRequestObject) (gen.ListConnectionsResponseObject, error) {
	reader, err := s.connectionReader(ctx)
	if err != nil {
		return nil, err
	}
	return reader.ListConnections(ctx, req)
}

// GetConnection delegates to Admin.
func (s *Server) GetConnection(ctx context.Context, req gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error) {
	reader, err := s.connectionReader(ctx)
	if err != nil {
		return nil, err
	}
	return reader.GetConnection(ctx, req)
}
