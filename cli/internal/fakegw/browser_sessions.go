package fakegw

import (
	"context"
	"net/http"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Browser is the one browser session of the fake gateway.
type Browser struct {
	// Answers are what opening and reading it answer, in this order. The last one stays.
	Answers     []gen.BrowserSession
	OpenProblem *gen.Problem
	// URL is its address. The first NotYet requests for it are refused with conflict.
	URL    string
	NotYet int
	// CDP, if set before the address is used, answers at addresses that end in /cdp.
	CDP http.Handler
	// OnClose, if set, runs before a close is answered.
	OnClose func()

	Asked         []gen.OpenBrowserSessionJSONBody
	Addresses     int
	Closed        []string
	Conditional   []bool
	PersonAtClose bool
}

func (b *Browser) next() gen.BrowserSession {
	a := b.Answers[0]
	if len(b.Answers) > 1 {
		b.Answers = b.Answers[1:]
	}
	return a
}

// OpenBrowserSession records the request.
func (g *Gateway) OpenBrowserSession(_ context.Context, req gen.OpenBrowserSessionRequestObject) (gen.OpenBrowserSessionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Browser.Asked = append(g.Browser.Asked, gen.OpenBrowserSessionJSONBody(*req.Body))
	if p := g.Browser.OpenProblem; p != nil {
		return gen.OpenBrowserSessiondefaultApplicationProblemPlusJSONResponse{StatusCode: p.Status, Body: *p}, nil
	}
	return gen.OpenBrowserSession200JSONResponse(g.Browser.next()), nil
}

// GetBrowserSession answers the next state.
func (g *Gateway) GetBrowserSession(context.Context, gen.GetBrowserSessionRequestObject) (gen.GetBrowserSessionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.GetBrowserSession200JSONResponse(g.Browser.next()), nil
}

// GetBrowserSessionAddress hands out the address.
func (g *Gateway) GetBrowserSessionAddress(context.Context, gen.GetBrowserSessionAddressRequestObject) (gen.GetBrowserSessionAddressResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Browser.Addresses++; g.Browser.Addresses <= g.Browser.NotYet {
		return gen.GetBrowserSessionAddressdefaultApplicationProblemPlusJSONResponse{StatusCode: http.StatusConflict,
			Body: Prob("conflict", http.StatusConflict, "")}, nil
	}
	return gen.GetBrowserSessionAddress200JSONResponse{Url: g.Browser.URL}, nil
}

// CloseBrowserSession records the session.
func (g *Gateway) CloseBrowserSession(_ context.Context, req gen.CloseBrowserSessionRequestObject) (gen.CloseBrowserSessionResponseObject, error) {
	if g.Browser.OnClose != nil {
		g.Browser.OnClose()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	conditional := req.Params.OnlyWithoutPerson != nil && *req.Params.OnlyWithoutPerson
	g.Browser.Conditional = append(g.Browser.Conditional, conditional)
	if !conditional || !g.Browser.PersonAtClose {
		g.Browser.Closed = append(g.Browser.Closed, req.Session)
	}
	return gen.CloseBrowserSession204Response{}, nil
}
