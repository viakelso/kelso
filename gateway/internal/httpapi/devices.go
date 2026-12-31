package httpapi

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Signed-in devices and agents, and agent logins from the web admin (22 Screens: Account; core.DeviceAdmin).

// ListSignedInDevices lists the caller's devices and agents with what their live families allow.
func (s *Server) ListSignedInDevices(ctx context.Context, _ gen.ListSignedInDevicesRequestObject) (gen.ListSignedInDevicesResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("signed-in devices")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, err := s.cfg.Devices.ListSignedIn(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.SignedInDeviceList{Items: make([]gen.SignedInDevice, 0, len(list))}
	for _, d := range list {
		scopes := d.Scopes
		if scopes == nil {
			scopes = []string{}
		}
		// Names and addresses came from the client: display-escaped, as the API declares.
		g := gen.SignedInDevice{Id: string(d.ID), Kind: gen.SignedInDeviceKind(d.Kind), Name: displayLine(d.Name),
			Parent: nonEmpty(string(d.Parent)), ClientId: nonEmpty(d.ClientID), ClientName: nonEmpty(displayLine(d.ClientName)),
			CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt, LastAddress: nonEmpty(displayLine(d.LastAddress)),
			Level: gen.Level(d.Level), Scopes: scopes, ExpiresAt: d.ExpiresAt}
		if d.Connections != nil {
			c := d.Connections
			g.Connections = &c
			if len(d.ConnectionLabels) > 0 {
				g.ConnectionLabels = &d.ConnectionLabels
			}
		}
		if d.Families > 0 {
			n := d.Families
			g.Families = &n
		}
		if d.Stopped {
			g.Stopped = &d.Stopped
		}
		out.Items = append(out.Items, g)
	}
	return gen.ListSignedInDevices200JSONResponse(out), nil
}

// RevokeSignedInDevice signs out a device or removes an agent (narrowing: the session suffices).
func (s *Server) RevokeSignedInDevice(ctx context.Context, req gen.RevokeSignedInDeviceRequestObject) (gen.RevokeSignedInDeviceResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("signed-in devices")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Devices.RevokeSignedIn(ctx, p, core.PrincipalID(req.Principal)); err != nil {
		return nil, err
	}
	return gen.RevokeSignedInDevice204Response{}, nil
}

// CreateAgentLogin issues a login for an agent the caller registered from the web session (step-up).
func (s *Server) CreateAgentLogin(ctx context.Context, req gen.CreateAgentLoginRequestObject) (gen.CreateAgentLoginResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("agent logins")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ttl, err := time.ParseDuration(b.Ttl)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "ttl")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	lr := core.AgentLoginRequest{TTL: ttl}
	if b.Connections != nil {
		lr.Connections = *b.Connections
	}
	if b.Scopes != nil {
		lr.Scopes = *b.Scopes
	}
	if b.Resources != nil {
		for _, r := range *b.Resources {
			lr.Resources = append(lr.Resources, string(r))
		}
	}
	l, err := s.cfg.Devices.CreateAgentLogin(ctx, p, core.AgentID(req.Agent), lr)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	out := gen.AgentLogin{Agent: genAgent(l.Agent), Scopes: l.Scopes, ExpiresAt: l.ExpiresAt,
		RefreshTokens: l.RefreshTokens, Session: nonEmpty(string(l.Session))}
	if l.Connections != nil {
		c := l.Connections
		out.Connections = &c
	}
	return gen.CreateAgentLogin201JSONResponse(out), nil
}

// ListCLIDownloads lists the CLI builds the gateway serves (none without --cli-downloads).
func (s *Server) ListCLIDownloads(_ context.Context, _ gen.ListCLIDownloadsRequestObject) (gen.ListCLIDownloadsResponseObject, error) {
	out := gen.CLIDownloadList{Items: []gen.CLIDownload{}}
	if s.cfg.CLIDownloads != nil && s.cfg.CLIDownloads.Version != "" {
		v := s.cfg.CLIDownloads.Version
		out.Version = &v
	}
	if s.cfg.CLIDownloads != nil && len(s.cfg.CLIDownloads.Licences) > 0 {
		l := slices.Clone(s.cfg.CLIDownloads.Licences)
		out.Licenses = &l
	}
	for _, f := range s.cfg.CLIDownloads.List() {
		out.Items = append(out.Items, gen.CLIDownload{Os: gen.CLIDownloadOs(f.OS), Arch: gen.CLIDownloadArch(f.Arch), File: f.Name,
			Url: f.URL, Sha256: f.SHA256, Size: f.Size})
	}
	return gen.ListCLIDownloads200JSONResponse(out), nil
}
