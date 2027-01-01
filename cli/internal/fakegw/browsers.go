package fakegw

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	kelso "viakelso.com/kelso/sdk/go"
)

// BrowserHostJoin is the secret of every browser host's join token the fake makes: a canary, so that the harness
// finds it in any output.
var BrowserHostJoin = "kelso_join_bht1_" + canary.New("browser-join")

// CreateBrowserHostToken makes a browser host's join token after a step-up. A token with a key is local.
func (g *Gateway) CreateBrowserHostToken(_ context.Context, req gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error) {
	if req.Body == nil {
		return gen.CreateBrowserHostTokendefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	body := map[string]any{"name": req.Body.Name, "scope": string(req.Body.Scope)}
	if req.Body.Machine != nil {
		body["machine"] = *req.Body.Machine
	}
	if req.Body.Key != nil {
		body["key"] = *req.Body.Key
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/browser-hosts/join-tokens", Body: body}) {
		return gen.CreateBrowserHostTokendefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	g.BrowserHostTokens = append(g.BrowserHostTokens, *req.Body)
	g.mu.Unlock()
	b64 := base64.RawURLEncoding.EncodeToString
	tb := sha256.Sum256([]byte("trust-bundle"))
	return gen.CreateBrowserHostToken201JSONResponse{
		Id: "join_bht1", Token: BrowserHostJoin, GatewayUrl: g.URL(), GatewayIdentity: b64(g.joinTokenGID()),
		TrustBundleHash: b64(tb[:]), ExpiresAt: g.now().Add(10 * time.Minute).UTC().Truncate(time.Second), Local: req.Body.Key != nil,
	}, nil
}

// ListBrowserHosts lists BrowserHosts, the removed and gone ones only when asked.
func (g *Gateway) ListBrowserHosts(_ context.Context, req gen.ListBrowserHostsRequestObject) (gen.ListBrowserHostsResponseObject, error) {
	all := req.Params.IncludeRemoved != nil && *req.Params.IncludeRemoved
	g.mu.Lock()
	defer g.mu.Unlock()
	out := gen.ListBrowserHosts200JSONResponse{Items: []gen.BrowserHost{}, Complete: true}
	for _, h := range g.BrowserHosts {
		if all || h.Status != gen.BrowserHostStatusRemoved && h.Status != gen.BrowserHostStatusGone {
			out.Items = append(out.Items, h)
		}
	}
	return out, nil
}

func (g *Gateway) GetBrowserHost(_ context.Context, req gen.GetBrowserHostRequestObject) (gen.GetBrowserHostResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := gen.BrowserHost{Id: req.Host, Status: gen.BrowserHostStatusActive}
	for _, candidate := range g.BrowserHosts {
		if candidate.Id == req.Host {
			h = candidate
			break
		}
	}
	if g.BrowserHostConnection != nil {
		h.LastConnection = g.BrowserHostConnection(req.Host)
	}
	if g.BrowserHostSignIns != nil {
		count := g.BrowserHostSignIns(req.Host)
		h.PersonSignIns = &count
	}
	if g.OmitBrowserHostSignIns {
		return hostWithoutSignInCount(h), nil
	}
	return gen.GetBrowserHost200JSONResponse(h), nil
}

// GiveUpBrowserHost says that a host doesn't come back, after a step-up.
func (g *Gateway) GiveUpBrowserHost(_ context.Context, req gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/browser-hosts/" + req.Host + "/give-up"}) {
		return gen.GiveUpBrowserHostdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.BrowserHosts {
		if g.BrowserHosts[i].Id == req.Host {
			g.BrowserHosts[i].Status = gen.BrowserHostStatusGone
			return gen.GiveUpBrowserHost200JSONResponse{Host: g.BrowserHosts[i], Unreached: []string{}}, nil
		}
	}
	return gen.GiveUpBrowserHostdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// BrowserHostGID is the gateway identity that its browser hosts' join tokens name, as a worker's gateway.json keeps it.
func (g *Gateway) BrowserHostGID() []byte { return g.joinTokenGID() }

// Dropping the observation after encoding exercises wire presence even when the fixture defaults to zero.
type hostWithoutSignInCount gen.BrowserHost

func (h hostWithoutSignInCount) VisitGetBrowserHostResponse(w http.ResponseWriter) error {
	body := bodyMap(h)
	delete(body, "person_sign_ins")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(body)
}
