package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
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
			Parent: nonEmpty(string(d.Parent)), AppName: nonEmpty(displayLine(d.AppName)), ClientId: nonEmpty(d.ClientID), ClientName: nonEmpty(displayLine(d.ClientName)),
			CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt, LastAddress: nonEmpty(displayLine(d.LastAddress)),
			Level: gen.Level(d.Level), Scopes: scopes, ExpiresAt: d.ExpiresAt, WithoutAgentAt: d.WithoutAgentAt, Reach: gen.LoginReach(d.Reach)}
		if len(d.Bundles) > 0 {
			n := namedRefs(d.Bundles)
			g.Bundles = &n
		}
		if len(d.Follows) > 0 {
			n := namedRefs(d.Follows)
			g.Follows = &n
		}
		if d.Connections != nil {
			c := d.Connections
			g.Connections = &c
			if len(d.ConnectionLabels) > 0 {
				g.ConnectionLabels = &d.ConnectionLabels
			}
			g.May = genMay(d.May)
		}
		if d.Families > 0 {
			n := d.Families
			g.Families = &n
		}
		if d.Stopped {
			g.Stopped = &d.Stopped
		}
		if d.HandoverNamedConnections {
			g.HandoverNamedConnections = &d.HandoverNamedConnections
		}
		if d.LimitsUnreadable {
			g.LimitsUnreadable = &d.LimitsUnreadable
		}
		if d.Offer != nil {
			o := genAgentOffer(*d.Offer)
			g.Offer = &o
		}
		if d.AwaitsKey {
			g.AwaitsKey = &d.AwaitsKey
		}
		if d.Access != nil {
			a := accessEnd(*d.Access)
			g.Access = &a
		}
		out.Items = append(out.Items, g)
	}
	return gen.ListSignedInDevices200JSONResponse(out), nil
}

// genMay is what a login may do on its connections as the API shows it, nil for no limit.
func genMay(may map[string][]string) *gen.ConnectionRights {
	if len(may) == 0 {
		return nil
	}
	out := make(gen.ConnectionRights, len(may))
	for con, cats := range may {
		out[con] = make([]gen.ActionCategory, 0, len(cats))
		for _, c := range cats {
			out[con] = append(out[con], gen.ActionCategory(c))
		}
	}
	return &out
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

// accessEnd is the API view of when an access ends.
func accessEnd(e core.AccessEnd) gen.AccessEnd {
	g := gen.AccessEnd{EndsAt: e.At, UnlessUsed: e.UnlessUsed, Soon: e.Soon, UntilEnded: e.Kept}
	if e.Chosen {
		g.Chosen = &e.Chosen
	}
	if e.LimitedBy != "" {
		by := gen.AccessEndLimitedBy(e.LimitedBy)
		g.LimitedBy = &by
	}
	if e.IdleLimit > 0 {
		s := int64(e.IdleLimit / time.Second)
		g.IdleLimitS = &s
	}
	return g
}

func (s *Server) keepAccess(ctx context.Context, holder string, how core.Keep, header *string) (gen.AccessEnd, error) {
	if s.cfg.Devices == nil {
		return gen.AccessEnd{}, unavailable("signed-in devices")
	}
	p, err := principal(ctx)
	if err != nil {
		return gen.AccessEnd{}, err
	}
	if how == core.KeepUntilEnded || how == core.KeepWithoutChosenEnd {
		if err := s.verifyStepUp(ctx, p, header); err != nil {
			return gen.AccessEnd{}, err
		}
	}
	e, err := s.cfg.Devices.KeepAccess(ctx, p, holder, how)
	return accessEnd(e), err
}

// KeepAccess counts as a use of a holder's access now (the session suffices: it goes on as it was).
func (s *Server) KeepAccess(ctx context.Context, req gen.KeepAccessRequestObject) (gen.KeepAccessResponseObject, error) {
	e, err := s.keepAccess(ctx, req.Holder, core.KeepNow, nil)
	if err != nil {
		return nil, err
	}
	return gen.KeepAccess200JSONResponse(e), nil
}

// KeepAccessUntilEnded lifts the default limit without use (step-up: it widens).
func (s *Server) KeepAccessUntilEnded(ctx context.Context, req gen.KeepAccessUntilEndedRequestObject) (gen.KeepAccessUntilEndedResponseObject, error) {
	e, err := s.keepAccess(ctx, req.Holder, core.KeepUntilEnded, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return gen.KeepAccessUntilEnded200JSONResponse(e), nil
}

// KeepAccessWhileUsed lets the default limit hold again.
func (s *Server) KeepAccessWhileUsed(ctx context.Context, req gen.KeepAccessWhileUsedRequestObject) (gen.KeepAccessWhileUsedResponseObject, error) {
	e, err := s.keepAccess(ctx, req.Holder, core.KeepByDefault, nil)
	if err != nil {
		return nil, err
	}
	return gen.KeepAccessWhileUsed200JSONResponse(e), nil
}

func (s *Server) stateWithoutAgent(ctx context.Context, device string, stated bool, header *string) error {
	if s.cfg.Devices == nil {
		return unavailable("signed-in devices")
	}
	p, err := principal(ctx)
	if err != nil {
		return err
	}
	if stated {
		if err := s.verifyStepUp(ctx, p, header); err != nil {
			return err
		}
	}
	return s.cfg.Devices.StateWithoutAgent(ctx, p, core.PrincipalID(device), stated)
}

// StateDeviceWithoutAgent states that no AI agent is behind a device (step-up: a service may allow more then).
func (s *Server) StateDeviceWithoutAgent(ctx context.Context, req gen.StateDeviceWithoutAgentRequestObject) (gen.StateDeviceWithoutAgentResponseObject, error) {
	if err := s.stateWithoutAgent(ctx, req.Principal, true, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return gen.StateDeviceWithoutAgent204Response{}, nil
}

// WithdrawDeviceWithoutAgent takes the statement back (narrowing: the session suffices).
func (s *Server) WithdrawDeviceWithoutAgent(ctx context.Context, req gen.WithdrawDeviceWithoutAgentRequestObject) (gen.WithdrawDeviceWithoutAgentResponseObject, error) {
	if err := s.stateWithoutAgent(ctx, req.Principal, false, nil); err != nil {
		return nil, err
	}
	return gen.WithdrawDeviceWithoutAgent204Response{}, nil
}

// RemoveChosenEnd takes the end off that the caller chose for an agent's login (step-up: it widens).
func (s *Server) RemoveChosenEnd(ctx context.Context, req gen.RemoveChosenEndRequestObject) (gen.RemoveChosenEndResponseObject, error) {
	e, err := s.keepAccess(ctx, req.Holder, core.KeepWithoutChosenEnd, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return gen.RemoveChosenEnd200JSONResponse(e), nil
}

// SeeEndedAccess takes an ended access off GET /v1/me: the person has seen it (the session suffices).
func (s *Server) SeeEndedAccess(ctx context.Context, req gen.SeeEndedAccessRequestObject) (gen.SeeEndedAccessResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("signed-in devices")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Devices.EndSeen(ctx, p, req.Holder); err != nil {
		return nil, err
	}
	return gen.SeeEndedAccess204Response{}, nil
}

// CreateAgentLogin issues a login for an agent the caller registered (step-up).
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
	lr, err := agentLoginRequest(*b)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	l, err := s.cfg.Devices.CreateAgentLogin(ctx, p, core.AgentID(req.Agent), lr)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.CreateAgentLogin201JSONResponse(genAgentLogin(l)), nil
}

func genAgentLogin(l core.AgentLogin) gen.AgentLogin {
	out := gen.AgentLogin{Agent: genAgent(l.Agent), Scopes: l.Scopes, ExpiresAt: l.ExpiresAt, UntilEnded: l.UntilEnded,
		RefreshTokens: l.RefreshTokens, Session: nonEmpty(string(l.Session)), Reach: gen.LoginReach(l.Reach)}
	if len(l.Follows) > 0 {
		f := namedRefs(l.Follows)
		out.Follows = &f
	}
	if l.Connections != nil {
		c := l.Connections
		out.Connections = &c
	}
	out.May = genMay(l.May)
	return out
}

func mayOf(may *gen.ConnectionRights) map[string][]string {
	if may == nil {
		return nil
	}
	out := make(map[string][]string, len(*may))
	for con, cats := range *may {
		out[con] = []string{}
		for _, c := range cats {
			out[con] = append(out[con], string(c))
		}
	}
	return out
}

func limitsOfAgent(b gen.AgentLimits) core.LimitsOfAgent {
	l := core.LimitsOfAgent{May: mayOf(b.May), ReadOnly: b.ReadOnly}
	if b.PersonalOnly != nil {
		l.PersonalOnly = *b.PersonalOnly
	}
	if b.Connections != nil {
		l.Connections = append([]string{}, *b.Connections...) // an empty list is refused, not taken as every connection
	}
	return l
}

// AgentLimitsRequestOf decodes a change of an agent's limits and the version it names, for its step-up.
func AgentLimitsRequestOf(body json.RawMessage, ifMatch string) (core.LimitsOfAgent, string, error) {
	var b gen.AgentLimits
	if json.Unmarshal(body, &b) != nil {
		return core.LimitsOfAgent{}, "", kelso.New(problem.InvalidInput, "body")
	}
	v := limitsVersion(&ifMatch)
	if v == "" {
		return core.LimitsOfAgent{}, "", kelso.New(problem.InvalidInput, "If-Match is required: the ETag of GET")
	}
	return limitsOfAgent(b), v, nil
}

func limitsVersion(ifMatch *string) string { return strings.Trim(str(ifMatch), `"`) }

func agentLimitsView(l core.AgentLimits) (gen.AgentLimitsView, *string) {
	v := gen.AgentLimitsView{May: genMay(l.May), ReadOnly: l.ReadOnly, Differ: l.Differ, Following: l.Following}
	if l.PersonalOnly {
		v.PersonalOnly = &l.PersonalOnly
	}
	if l.Connections != nil {
		v.Connections = &l.Connections
	}
	if len(l.Follows) > 0 {
		f := namedRefs(l.Follows)
		v.Follows = &f
	}
	return v, nonEmpty(`"` + l.Version + `"`)
}

// GetAgentLimits returns what an agent of the caller may do with its own login.
func (s *Server) GetAgentLimits(ctx context.Context, req gen.GetAgentLimitsRequestObject) (gen.GetAgentLimitsResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("agent logins")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	l, err := s.cfg.Devices.AgentLimits(ctx, p, core.AgentID(req.Agent))
	if err != nil {
		return nil, err
	}
	v, etag := agentLimitsView(l)
	return gen.GetAgentLimits200JSONResponse{Body: v, Headers: gen.GetAgentLimits200ResponseHeaders{ETag: etag}}, nil
}

// PutAgentLimits replaces it (step-up when the agent gets anything more).
func (s *Server) PutAgentLimits(ctx context.Context, req gen.PutAgentLimitsRequestObject) (gen.PutAgentLimitsResponseObject, error) {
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
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	l, err := s.cfg.Devices.SetAgentLimits(ctx, p, core.AgentID(req.Agent), limitsVersion(req.Params.IfMatch), limitsOfAgent(*b), stepped)
	if err != nil {
		return nil, err
	}
	v, etag := agentLimitsView(l)
	return gen.PutAgentLimits200JSONResponse{Body: v, Headers: gen.PutAgentLimits200ResponseHeaders{ETag: etag}}, nil
}

// ResetAgentKey takes an agent's key away and answers with the code for a new one (step-up).
func (s *Server) ResetAgentKey(ctx context.Context, req gen.ResetAgentKeyRequestObject) (gen.ResetAgentKeyResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("agent logins")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	c, err := s.cfg.Devices.ResetAgentKey(ctx, p, core.AgentID(req.Agent))
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.ResetAgentKey201JSONResponse{Code: c.Code, ExpiresAt: c.ExpiresAt}, nil
}

// BindAgentKey binds a new key to an agent with the code of its person, limited per client address as a sign-in's start is.
func (s *Server) BindAgentKey(ctx context.Context, req gen.BindAgentKeyRequestObject) (gen.BindAgentKeyResponseObject, error) {
	if s.cfg.Devices == nil {
		return nil, unavailable("agent logins")
	}
	ri := info(ctx)
	if ok, wait := s.devices.allow(ri.clientAddr, s.now()); !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "agent key", RetryAfter: wait}
		s.auditRefusal(ri.r, nil, err)
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	logins, err := s.cfg.Devices.BindAgentKey(ctx, s.cfg.Workspace, core.AgentID(req.Agent), core.AgentKeyRequest{Code: b.Code,
		DPoP: str(req.Params.DPoP), Method: http.MethodPost, URL: s.requestURL(ctx)})
	if err != nil {
		return nil, err
	}
	ri.header.Set("Cache-Control", "no-store")
	out := gen.BindAgentKey200JSONResponse{Logins: []gen.AgentLogin{}}
	for _, l := range logins {
		out.Logins = append(out.Logins, genAgentLogin(l))
	}
	return out, nil
}

func agentLoginRequest(b gen.CreateAgentLoginJSONRequestBody) (core.AgentLoginRequest, error) {
	lr := core.AgentLoginRequest{UntilEnded: b.UntilEnded != nil && *b.UntilEnded}
	if b.Ttl != nil {
		var err error
		if lr.TTL, err = time.ParseDuration(*b.Ttl); err != nil || lr.TTL == 0 {
			return core.AgentLoginRequest{}, kelso.New(problem.InvalidInput, "ttl")
		}
	}
	if b.Connections != nil {
		lr.Connections = *b.Connections
	}
	lr.May = mayOf(b.May)
	if b.Follow != nil {
		lr.Follow = make([]core.FollowBundle, 0, len(*b.Follow)) // an empty list is refused, not read as none
		for _, f := range *b.Follow {
			lr.Follow = append(lr.Follow, core.FollowBundle{Bundle: f.Bundle, Version: int(f.Version)})
		}
	}
	if b.Ops != nil {
		lr.Ops = *b.Ops
	}
	if b.Scopes != nil {
		lr.Scopes = *b.Scopes
	}
	if b.Resources != nil {
		for _, r := range *b.Resources {
			lr.Resources = append(lr.Resources, string(r))
		}
	}
	return lr, nil
}

// AgentLoginRequestOf decodes the body of an agent's login, for its step-up.
func AgentLoginRequestOf(body json.RawMessage) (core.AgentLoginRequest, error) {
	var b gen.CreateAgentLoginJSONRequestBody
	if json.Unmarshal(body, &b) != nil {
		return core.AgentLoginRequest{}, kelso.New(problem.InvalidInput, "body")
	}
	return agentLoginRequest(b)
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
