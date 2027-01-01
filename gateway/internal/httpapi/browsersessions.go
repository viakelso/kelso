package httpapi

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// BrowserSessions is the part of browsers.Service that an agent uses. It knows who may do what.
type BrowserSessions interface {
	Request(ctx context.Context, p core.Principal, r browsers.OpenRequest) (browsers.Opened, error)
	Get(ctx context.Context, p core.Principal, id string) (browsers.Session, error)
	Connect(ctx context.Context, p core.Principal, id string) (string, error)
	Close(ctx context.Context, p core.Principal, id string, onlyWithoutPerson ...bool) error
}

func (s *Server) browserSessions(ctx context.Context) (BrowserSessions, core.Principal, error) {
	if s.cfg.Browsers == nil {
		return nil, core.Principal{}, unavailable("browser sessions")
	}
	p, err := principal(ctx)
	return s.cfg.Browsers, p, err
}

// OpenBrowserSession opens a browser session, or has a person asked for it.
func (s *Server) OpenBrowserSession(ctx context.Context, req gen.OpenBrowserSessionRequestObject) (gen.OpenBrowserSessionResponseObject, error) {
	b, p, err := s.browserSessions(ctx)
	if err != nil {
		return nil, err
	}
	in := req.Body
	r := browsers.OpenRequest{Purpose: in.Purpose, Length: browsers.DefaultLength}
	if in.Profile != nil {
		r.Profile = *in.Profile
	}
	if in.StartUrl != nil {
		r.StartURL = *in.StartUrl
	}
	if in.Length != nil {
		if r.Length, err = time.ParseDuration(*in.Length); err != nil {
			return nil, kelso.New(problem.InvalidInput, "length")
		}
	}
	o, err := b.Request(ctx, p, r)
	if err != nil {
		return nil, err
	}
	got, err := b.Get(ctx, p, o.Session)
	if err != nil {
		return nil, err
	}
	return gen.OpenBrowserSession200JSONResponse(genBrowserSession(got)), nil
}

// GetBrowserSession reads a browser session of the caller's own.
func (s *Server) GetBrowserSession(ctx context.Context, req gen.GetBrowserSessionRequestObject) (gen.GetBrowserSessionResponseObject, error) {
	b, p, err := s.browserSessions(ctx)
	if err != nil {
		return nil, err
	}
	got, err := b.Get(ctx, p, req.Session)
	if err != nil {
		return nil, err
	}
	return gen.GetBrowserSession200JSONResponse(genBrowserSession(got)), nil
}

// GetBrowserSessionAddress hands out the secret address of the caller's browser.
func (s *Server) GetBrowserSessionAddress(ctx context.Context, req gen.GetBrowserSessionAddressRequestObject) (gen.GetBrowserSessionAddressResponseObject, error) {
	b, p, err := s.browserSessions(ctx)
	if err != nil {
		return nil, err
	}
	url, err := b.Connect(ctx, p, req.Session)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.GetBrowserSessionAddress200JSONResponse{Url: url}, nil
}

// CloseBrowserSession ends a browser session of the caller's own.
func (s *Server) CloseBrowserSession(ctx context.Context, req gen.CloseBrowserSessionRequestObject) (gen.CloseBrowserSessionResponseObject, error) {
	b, p, err := s.browserSessions(ctx)
	if err != nil {
		return nil, err
	}
	if err := b.Close(ctx, p, req.Session, req.Params.OnlyWithoutPerson != nil && *req.Params.OnlyWithoutPerson); err != nil {
		return nil, err
	}
	return gen.CloseBrowserSession204Response{}, nil
}

func genBrowserSession(b browsers.Session) gen.BrowserSession {
	return gen.BrowserSession{Id: b.ID, Profile: b.Profile, State: gen.BrowserSessionState(b.State), Approval: nonEmpty(b.Approval),
		WaitsFor: nonEmpty(b.Uncertain), EndReason: nonEmpty(b.EndReason), LengthS: int(b.Length / time.Second), EndsBy: b.EndsBy}
}
