package httpapi

import (
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
)

// ConnectSessions keeps the connect sessions of managed workspaces (*managed.ConnectSessions): the first five methods serve the
// managing app, the others its customer's browser (connect_page.go).
type ConnectSessions interface {
	Connectors(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID) (list []managed.ConnectorOffer, newAccounts string, err error)
	Create(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, in managed.ConnectCreate) (managed.ConnectSession, error)
	Get(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id string) (managed.ConnectSession, error)
	Cancel(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id string) (managed.ConnectSession, error)
	Complete(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id, code, user string) (managed.ConnectSession, error)

	Page(ctx context.Context, wsp core.WorkspaceID, id, link string) (managed.ConnectPage, error)
	View(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (managed.ConnectPage, error)
	Start(ctx context.Context, wsp core.WorkspaceID, id, link, cookie string) error
	Back(ctx context.Context, wsp core.WorkspaceID, id, link, cookie string) (managed.ConnectPage, error)
	Callback(ctx context.Context, wsp core.WorkspaceID, id, cookie, state, code, issuer, refused string) error
	Browser(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (managed.ConnectPage, error)
	RetryReturn(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (managed.ConnectPage, error)

	// For a way in which the person types a secret, which only their browser and the pool's broker see.
	Server(ctx context.Context, wsp core.WorkspaceID, id, cookie string, typed map[string]string) error
	Renew(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string) error
	Target(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string) (to managed.SealTarget, ok bool, err error)
	Submit(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string, sealed []byte) (taken bool, err error)

	Settle(ctx context.Context, wsp core.WorkspaceID, id string, wait time.Duration)
}

// connecting is the calling app and the connect sessions of wsp, which it names.
func (s *Server) connecting(ctx context.Context, wsp string) (by core.ManagingCaller, c ConnectSessions, err error) {
	by, ok := core.ManagingCallerFrom(ctx)
	switch {
	case !ok:
		return by, nil, kelso.New(problem.Unauthenticated, "")
	case s.cfg.Connect == nil:
		return by, nil, notWired("connect sessions")
	case wsp != "" && ids.Check(ids.PrefixWorkspace, wsp) != nil:
		return by, nil, kelso.New(problem.WorkspaceUnknown, "")
	}
	return by, s.cfg.Connect, nil
}

// connectingTo is connecting for an operation on one session. What is no session's id names none, and never gets to the database.
func (s *Server) connectingTo(ctx context.Context, wsp, id string) (by core.ManagingCaller, c ConnectSessions, err error) {
	if by, c, err = s.connecting(ctx, wsp); err == nil && ids.Check(ids.PrefixConnectSession, id) != nil {
		err = kelso.New(problem.NotFound, "")
	}
	return by, c, err
}

// ListManagedConnectors lists the connectors the app can offer.
func (s *Server) ListManagedConnectors(ctx context.Context, req gen.ListManagedConnectorsRequestObject) (gen.ListManagedConnectorsResponseObject, error) {
	wsp := ""
	if v := req.Params.Workspace; v != nil {
		if wsp = *v; wsp == "" {
			return nil, kelso.New(problem.InvalidInput, "workspace")
		}
	}
	by, c, err := s.connecting(ctx, wsp)
	if err != nil {
		return nil, err
	}
	list, newAccounts, err := c.Connectors(ctx, by, core.WorkspaceID(wsp))
	if err != nil {
		return nil, err
	}
	out := gen.ListManagedConnectors200JSONResponse{Items: make([]gen.ManagedConnector, len(list)), NewAccounts: (*gen.ManagedNewAccounts)(nonEmpty(newAccounts))}
	for i, o := range list {
		m := gen.ManagedConnector{Connector: o.Connector, Name: o.Name}
		if o.Known {
			offered := o.NotOffered == ""
			m.Offered = &offered
			m.NotOffered = (*gen.ManagedConnectorNotOffered)(nonEmpty(o.NotOffered))
			if offered && o.App != "" {
				whose := gen.ManagedConnectorOauthAppHost
				if o.App == "product" {
					whose = gen.ManagedConnectorOauthAppOwn
				}
				m.OauthApp = &whose
			}
		}
		m.SignIns = SignIns(o.Ways, o.Default)
		out.Items[i] = m
	}
	return out, nil
}

// SignIns are the ways to sign in at a connector as the API gives them, nil without any.
func SignIns(ways []managed.SignInWay, def string) *[]gen.ManagedSignIn {
	if len(ways) == 0 {
		return nil
	}
	out := make([]gen.ManagedSignIn, len(ways))
	for i, way := range ways {
		as := gen.ManagedSignInSignsInAsPerson
		if way.Bot {
			as = gen.ManagedSignInSignsInAsBot
		}
		out[i] = gen.ManagedSignIn{Id: way.ID, Description: way.Description, Method: gen.ManagedSignInMethod(way.Method()), SignsInAs: as, AsksFor: way.AsksFor, AsksToWrite: way.Writes, Default: way.ID == def}
		if len(way.Before) > 0 {
			out[i].Before = &way.Before
		}
		if way.AdminApproves {
			out[i].AdminMayHaveToApprove = &way.AdminApproves
		}
	}
	return &out
}

// CreateConnectSession makes a session and gives its link, once.
func (s *Server) CreateConnectSession(ctx context.Context, req gen.CreateConnectSessionRequestObject) (gen.CreateConnectSessionResponseObject, error) {
	by, c, err := s.connecting(ctx, req.Ws)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	in := managed.ConnectCreate{User: b.User, Connector: b.Connector, ReturnURL: b.ReturnUrl, State: b.State}
	if b.SignIn != nil {
		if in.SignIn = *b.SignIn; in.SignIn == "" {
			return nil, kelso.New(problem.InvalidInput, "sign_in")
		}
	}
	if b.Connection != nil {
		if in.Connection = core.ConnectionID(*b.Connection); ids.Check(ids.PrefixConnection, *b.Connection) != nil {
			return nil, kelso.New(problem.NotFound, "")
		}
	}
	v, err := c.Create(ctx, by, core.WorkspaceID(req.Ws), in)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.CreateConnectSession201JSONResponse{Id: v.ID, State: gen.ConnectSessionNewState(v.State), User: v.User, Connector: v.Connector,
		SignIn: nonEmpty(v.SignIn), NewAccounts: (*gen.ManagedNewAccounts)(nonEmpty(v.NewAccounts)), Deadline: v.Deadline.UTC(), Url: v.URL}, nil
}

// GetConnectSession reads a session.
func (s *Server) GetConnectSession(ctx context.Context, req gen.GetConnectSessionRequestObject) (gen.GetConnectSessionResponseObject, error) {
	by, c, err := s.connectingTo(ctx, req.Ws, req.Session)
	if err != nil {
		return nil, err
	}
	v, err := c.Get(ctx, by, core.WorkspaceID(req.Ws), req.Session)
	if err != nil {
		return nil, err
	}
	var out gen.GetConnectSession200JSONResponse
	return out, connectAnswer(v, &out)
}

// CancelConnectSession ends a session, unless the broker has completed it first.
func (s *Server) CancelConnectSession(ctx context.Context, req gen.CancelConnectSessionRequestObject) (gen.CancelConnectSessionResponseObject, error) {
	by, c, err := s.connectingTo(ctx, req.Ws, req.Session)
	if err != nil {
		return nil, err
	}
	v, err := c.Cancel(ctx, by, core.WorkspaceID(req.Ws), req.Session)
	if err == nil {
		v, err = s.settled(ctx, c, by, core.WorkspaceID(req.Ws), v)
	}
	if err != nil {
		return nil, err
	}
	if v.State == "completing" {
		var out gen.CancelConnectSession202JSONResponse
		return out, connectAnswer(v, &out)
	}
	var out gen.CancelConnectSession200JSONResponse
	return out, connectAnswer(v, &out)
}

// CompleteConnectSession finishes a session with the code the browser brought back.
func (s *Server) CompleteConnectSession(ctx context.Context, req gen.CompleteConnectSessionRequestObject) (gen.CompleteConnectSessionResponseObject, error) {
	by, c, err := s.connectingTo(ctx, req.Ws, req.Session)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	v, err := c.Complete(ctx, by, core.WorkspaceID(req.Ws), req.Session, str(b.Code), b.User)
	if err == nil {
		v, err = s.settled(ctx, c, by, core.WorkspaceID(req.Ws), v)
	}
	if err != nil {
		return nil, err
	}
	if v.State == "completing" {
		var out gen.CompleteConnectSession202JSONResponse
		return out, connectAnswer(v, &out)
	}
	var out gen.CompleteConnectSession200JSONResponse
	return out, connectAnswer(v, &out)
}

// connectAnswerWait is how long completing or cancelling a session waits for the broker. Callers often give up after 10 to
// 20 seconds, and would never see the 202.
const connectAnswerWait = 5 * time.Second

// settled waits a moment for the broker's decision on a session that is completing, so that the app seldom has to ask again.
func (s *Server) settled(ctx context.Context, c ConnectSessions, by core.ManagingCaller, wsp core.WorkspaceID, v managed.ConnectSession) (managed.ConnectSession, error) {
	if v.State != "completing" {
		return v, nil
	}
	c.Settle(ctx, wsp, v.ID, connectAnswerWait)
	return c.Get(ctx, by, wsp, v.ID)
}

// connectAnswer puts v in the generated type of its state: ConnectSession has the document's names, and only the fields
// its state may show.
func connectAnswer(v managed.ConnectSession, out any) error {
	if v.Deadline != nil {
		d := v.Deadline.UTC()
		v.Deadline = &d
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}
