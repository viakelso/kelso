package fakegw

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Owner confirmations from the CLI (28): the fake builds a real statement over the connection asked for, opens a
// hand-off that completes after ConfirmAfter polls with an assertion whose client data names the statement's
// challenge, and takes a create that carries it without a step-up.

// ConfirmedConnection is the id of a connection created with an owner confirmation.
const ConfirmedConnection = "con_01jconfirmedconfirmedconf1"

// ConfirmBroker is the broker a statement names.
const ConfirmBroker = "brk_01jconfirmbrokerconfirmbro"

// Confirm configures the confirmation routes; the zero value serves an honest gateway.
type Confirm struct {
	// Edit, when set, changes the statement and its record before they are encoded (a gateway asking for another
	// connection than the one requested).
	Edit func(st *brokerlocal.ConnectionStatement, rec *brokerlocal.ConnectionRecord)
	// OptionsChallenge, when set, is the WebAuthn options' challenge instead of the statement's.
	OptionsChallenge string
	// After is how many polls of the hand-off answer pending before it completes.
	After int
	// Outcome, when set, is the final status instead of completed ("expired").
	Outcome string
	// AssertionChallenge and Origin, when set, are the deposited client data's challenge and origin.
	AssertionChallenge, Origin string
	// NoHandOff makes opening a hand-off answer 404, as a gateway before 28 would.
	NoHandOff bool
	// Required makes a create without a confirmation answer confirmation_required, as for a confirmed broker (27).
	Required bool

	// Prepared counts the statements served; Opened the hand-offs; Proofs the confirmations the creates carried.
	Prepared, Opened int
	Proofs           []gen.ConnectionConfirmationProof

	statement string
	polls     int
}

func (g *Gateway) PrepareConnectionConfirmation(_ context.Context, req gen.PrepareConnectionConfirmationRequestObject) (gen.PrepareConnectionConfirmationResponseObject, error) {
	b := req.Body
	cfg := map[string]string{}
	if b.Config != nil {
		cfg = *b.Config
	}
	host := cfg["host"]
	if host == "" {
		host = "api.github.com"
	}
	scope := brokerlocal.ScopeShared
	if b.Scope != nil {
		scope = string(*b.Scope)
	}
	port := uint16(8443)
	rec := brokerlocal.ConnectionRecord{V: 1, ID: ConfirmedConnection, Connector: b.Connector, Major: 1, Config: cfg,
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: host, PathPrefix: "/rest/api/2/"},
			{Scheme: "https", Host: host, Port: &port, PathPrefix: "/rest/api/2/"}}},
		Slots: []string{"default"}, Scope: scope,
		Ceiling: brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, Raw: "deny", MCP: "deny",
			Rate: brokerlocal.Rate{RPS: 5, Burst: 10, Concurrency: 4}}, Status: brokerlocal.StatusActive}
	if b.Owner != nil {
		rec.Owner = *b.Owner
	}
	now := g.now()
	st := brokerlocal.ConnectionStatement{V: 1, Wsp: Workspace, Brk: ConfirmBroker, Label: b.Label,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(5 * time.Minute).Unix())} //nolint:gosec // G115: a test clock
	if g.Confirm.Edit != nil {
		g.Confirm.Edit(&st, &rec)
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
	challenge := base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(raw))
	if g.Confirm.OptionsChallenge != "" {
		challenge = g.Confirm.OptionsChallenge
	}
	g.mu.Lock()
	g.Confirm.Prepared++
	g.Confirm.statement = enc
	g.mu.Unlock()
	return gen.PrepareConnectionConfirmation200JSONResponse{Statement: enc, Broker: ConfirmBroker, ConnectionId: ConfirmedConnection,
		ExpiresAt: time.Unix(int64(st.Exp), 0), Fence: []string{"https://" + host + "/rest/api/2/"}, //nolint:gosec // G115: a test clock
		PublicKey: map[string]any{"challenge": challenge, "rpId": "127.0.0.1", "userVerification": "required"}}, nil
}

func (g *Gateway) OpenConnectionConfirmationHandOff(_ context.Context, req gen.OpenConnectionConfirmationHandOffRequestObject) (gen.OpenConnectionConfirmationHandOffResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Confirm.NoHandOff {
		return gen.OpenConnectionConfirmationHandOffdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	if req.Body.Statement != g.Confirm.statement {
		return gen.OpenConnectionConfirmationHandOffdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "not the statement served"), StatusCode: 400}, nil
	}
	g.Confirm.Opened++
	g.Confirm.polls = 0
	return gen.OpenConnectionConfirmationHandOff201JSONResponse{ChallengeId: "cch_confirm", Status: "pending", ExpiresAt: g.now().Add(5 * time.Minute)}, nil
}

func (g *Gateway) GetConnectionConfirmationHandOff(_ context.Context, req gen.GetConnectionConfirmationHandOffRequestObject) (gen.GetConnectionConfirmationHandOffResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if req.ChallengeId != "cch_confirm" || g.Confirm.Opened == 0 {
		return gen.GetConnectionConfirmationHandOffdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Confirm.polls++
	st := gen.GetConnectionConfirmationHandOff200JSONResponse{ChallengeId: req.ChallengeId, Status: "pending", ExpiresAt: g.now().Add(5 * time.Minute)}
	switch {
	case g.Confirm.polls <= g.Confirm.After:
	case g.Confirm.Outcome != "":
		st.Status = gen.ConfirmationHandOffStatusStatus(g.Confirm.Outcome)
	default:
		raw, _ := base64.RawURLEncoding.DecodeString(g.Confirm.statement)
		challenge := base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(raw))
		if g.Confirm.AssertionChallenge != "" {
			challenge = g.Confirm.AssertionChallenge
		}
		origin := g.Server.URL
		if g.Confirm.Origin != "" {
			origin = g.Confirm.Origin
		}
		cdj, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin})
		cred := map[string]any{"id": "Y3JlZA", "rawId": "Y3JlZA", "type": "public-key", "response": map[string]any{
			"clientDataJSON": base64.RawURLEncoding.EncodeToString(cdj), "authenticatorData": "YXV0aA", "signature": "c2ln"}}
		st.Status, st.Credential = "completed", &cred
	}
	return st, nil
}

// createConfirmed takes a create that carries an owner confirmation: the statement served and an assertion over
// its challenge, with no step-up (the confirmation is the step-up).
func (g *Gateway) createConfirmed(req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	pf := *req.Body.Confirmation
	g.mu.Lock()
	defer g.mu.Unlock()
	raw, _ := base64.RawURLEncoding.DecodeString(pf.Statement)
	resp, _ := pf.Credential["response"].(map[string]any)
	enc, _ := resp["clientDataJSON"].(string)
	cdj, _ := base64.RawURLEncoding.DecodeString(enc)
	var cd struct{ Challenge string }
	_ = json.Unmarshal(cdj, &cd)
	if pf.Statement != g.Confirm.statement || cd.Challenge != base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(raw)) {
		pr := Prob("invalid_input", 400, "confirmation invalid")
		refusal := brokerlocal.CodeConfirmationInvalid
		pr.Refusal = &refusal
		return gen.CreateConnectiondefaultApplicationProblemPlusJSONResponse{Body: pr, StatusCode: 400}, nil
	}
	g.Confirm.Proofs = append(g.Confirm.Proofs, pf)
	g.Creates = append(g.Creates, *req.Body)
	c := gen.Connection{Id: ConfirmedConnection, Label: req.Body.Label, Connector: req.Body.Connector, ConnectorMajor: 1,
		BrokerGroup: req.Body.BrokerGroup, Status: gen.ConnectionStatusActive, Scope: gen.ConnectionScopeShared, Config: req.Body.Config}
	return gen.CreateConnection201JSONResponse(c), nil
}
