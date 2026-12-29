package fakegw

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
	kelso "viakelso.com/kelso/sdk/go"
)

// Refresh configures connection refreshes (09 Connector updates): the plan served for any connection, and the
// refreshes taken, with a step-up or, when Plan.Confirmation is set, an owner confirmation through the hand-off.
type Refresh struct {
	Plan gen.ConnectionRefreshPlan
	// Edit, when set, changes the confirmation statement and its record before they are encoded.
	Edit func(st *brokerlocal.ConnectionStatement, rec *brokerlocal.ConnectionRecord)
	// Done are the connections refreshed; Proofs the confirmations those refreshes carried.
	Done   []string
	Proofs []gen.ConnectionConfirmationProof
}

func (g *Gateway) GetConnectionRefresh(_ context.Context, req gen.GetConnectionRefreshRequestObject) (gen.GetConnectionRefreshResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	pl := g.Refresh.Plan
	pl.Connection = req.Connection
	return gen.GetConnectionRefresh200JSONResponse(pl), nil
}

func (g *Gateway) PrepareConnectionRefreshConfirmation(_ context.Context, req gen.PrepareConnectionRefreshConfirmationRequestObject) (gen.PrepareConnectionRefreshConfirmationResponseObject, error) {
	g.mu.Lock()
	pl := g.Refresh.Plan
	edit := g.Refresh.Edit
	g.mu.Unlock()
	fence := map[string][]brokerlocal.FenceEntry{}
	for _, u := range pl.Fence {
		host, path := splitURL(u)
		fence["default"] = append(fence["default"], brokerlocal.FenceEntry{Scheme: "https", Host: host, PathPrefix: path})
	}
	rec := brokerlocal.ConnectionRecord{V: 1, ID: req.Connection, Connector: pl.Connector, Major: 1, Config: map[string]string{},
		Fence: fence, Slots: []string{"default"}, Scope: brokerlocal.ScopeShared,
		Ceiling: brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, Raw: "deny", MCP: "deny",
			Rate: brokerlocal.Rate{RPS: 5, Burst: 10, Concurrency: 4}}, Status: brokerlocal.StatusActive}
	now := g.now()
	st := brokerlocal.ConnectionStatement{V: 1, Wsp: Workspace, Brk: ConfirmBroker, Label: pl.Label,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(5 * time.Minute).Unix())} //nolint:gosec // G115: a test clock
	if edit != nil {
		edit(&st, &rec)
	}
	var err error
	if st.Rec, err = brokerlocal.Marshal(rec); err != nil {
		g.T.Fatal(err)
	}
	raw, err := brokerlocal.MarshalStatement(st)
	if err != nil {
		g.T.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	g.mu.Lock()
	g.Confirm.Prepared++
	g.Confirm.statement = enc
	g.mu.Unlock()
	return gen.PrepareConnectionRefreshConfirmation200JSONResponse{Statement: enc, Broker: ConfirmBroker, ConnectionId: req.Connection,
		ExpiresAt: time.Unix(int64(st.Exp), 0), Fence: pl.Fence, //nolint:gosec // G115: a test clock
		PublicKey: map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(raw)),
			"rpId": "127.0.0.1", "userVerification": "required"}}, nil
}

func (g *Gateway) RefreshConnection(_ context.Context, req gen.RefreshConnectionRequestObject) (gen.RefreshConnectionResponseObject, error) {
	refused := func(code, refusal string, status int) (gen.RefreshConnectionResponseObject, error) {
		pr := Prob(code, status, "")
		if refusal != "" {
			pr.Refusal = &refusal
		}
		return gen.RefreshConnectiondefaultApplicationProblemPlusJSONResponse{Body: pr, StatusCode: status}, nil
	}
	g.mu.Lock()
	confirm, plan := g.Refresh.Plan.Confirmation, g.Refresh.Plan.Plan
	g.mu.Unlock()
	// The refresh names the plan it shows: the gateway refuses another.
	var sent *string
	if req.Body != nil {
		sent = req.Body.Plan
	}
	if sent != nil && *sent != plan {
		return refused("conflict", "", 409)
	}
	if req.Body != nil && req.Body.Confirmation != nil {
		pf := *req.Body.Confirmation
		raw, _ := base64.RawURLEncoding.DecodeString(pf.Statement)
		resp, _ := pf.Credential["response"].(map[string]any)
		enc, _ := resp["clientDataJSON"].(string)
		cdj, _ := base64.RawURLEncoding.DecodeString(enc)
		var cd struct{ Challenge string }
		_ = json.Unmarshal(cdj, &cd)
		g.mu.Lock()
		ok := confirm && pf.Statement == g.Confirm.statement &&
			cd.Challenge == base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(raw))
		if ok {
			g.Refresh.Proofs = append(g.Refresh.Proofs, pf)
		}
		g.mu.Unlock()
		if !ok {
			return refused("invalid_input", brokerlocal.CodeConfirmationInvalid, 400)
		}
	} else {
		if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/refresh",
			Params: map[string]string{"connection": req.Connection}, Body: map[string]any{"plan": plan}}) || sent == nil {
			return refused("step_up_required", "", 401)
		}
		if confirm {
			return refused("invalid_input", brokerlocal.CodeConfirmationRequired, 400)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Refresh.Done = append(g.Refresh.Done, req.Connection)
	fence := g.Refresh.Plan.Fence
	c := gen.Connection{Id: req.Connection, Label: g.Refresh.Plan.Label, Connector: g.Refresh.Plan.Connector, ConnectorMajor: 1,
		Status: gen.ConnectionStatusActive, Scope: gen.ConnectionScopeShared, Fence: &fence}
	return gen.RefreshConnection200JSONResponse(c), nil
}

// splitURL is the host and path of an https URL.
func splitURL(u string) (string, string) {
	rest := u[len("https://"):]
	for i := range len(rest) {
		if rest[i] == '/' {
			return rest[:i], rest[i:]
		}
	}
	return rest, "/"
}
