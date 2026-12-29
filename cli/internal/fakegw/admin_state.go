package fakegw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// AdminState is what the token, content-release, connection-state and broker-approval routes answer from and record.
type AdminState struct {
	// Families is what listTokenFamilies answers, PageSize items a page (0: all in one).
	Families []gen.TokenFamily
	PageSize int
	// Revoked are the families revokeTokenFamily revoked, in order.
	Revoked []string
	// Releases are the withheld ids requestContentRelease was asked for; each creates a pending approval.
	Releases []string
	// Decide, when set, decides each release's approval at once: what waitApproval answers for it.
	Decide func(a gen.Approval) gen.ApprovalWait
	// Ceilings are the ceilings narrowConnectionCeiling accepted, and IfMatch the If-Match each came with.
	Ceilings []gen.Ceiling
	IfMatch  []string
	// Approved are the SAS strings approveBroker was sent, in order.
	Approved []string
}

// ConnectionETag is a connection's ETag: it changes with anything in it, as the gateway's record digest does.
func ConnectionETag(c gen.Connection) string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}

// ListTokenFamilies pages through Admin.Families.
func (g *Gateway) ListTokenFamilies(_ context.Context, req gen.ListTokenFamiliesRequestObject) (gen.ListTokenFamiliesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	start := 0
	if req.Params.Cursor != nil {
		_, _ = fmt.Sscanf(*req.Params.Cursor, "at-%d", &start)
	}
	end := len(g.Admin.Families)
	if g.Admin.PageSize > 0 {
		end = min(start+g.Admin.PageSize, end)
	}
	out := gen.ListTokenFamilies200JSONResponse{Items: append([]gen.TokenFamily{}, g.Admin.Families[min(start, end):end]...), Complete: end == len(g.Admin.Families)}
	if !out.Complete {
		next := fmt.Sprintf("at-%d", end)
		out.Next = &next
	}
	return out, nil
}

// RevokeTokenFamily marks a family and the families under it revoked.
func (g *Gateway) RevokeTokenFamily(_ context.Context, req gen.RevokeTokenFamilyRequestObject) (gen.RevokeTokenFamilyResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	found := false
	now := g.now()
	for i, f := range g.Admin.Families {
		if f.Id == req.Family || (f.Parent != nil && *f.Parent == req.Family) {
			found = true
			g.Admin.Families[i].RevokedAt = &now
		}
	}
	if !found {
		return gen.RevokeTokenFamilydefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Admin.Revoked = append(g.Admin.Revoked, req.Family)
	return gen.RevokeTokenFamily204Response{}, nil
}

// RequestContentRelease holds the release for approval, as the gateway does: a person decides it alone.
func (g *Gateway) RequestContentRelease(_ context.Context, req gen.RequestContentReleaseRequestObject) (gen.RequestContentReleaseResponseObject, error) {
	if req.Body == nil || req.Body.WithheldId == "" {
		return gen.RequestContentReleasedefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "withheld_id"), StatusCode: 400}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Admin.Releases = append(g.Admin.Releases, req.Body.WithheldId)
	g.n++
	id := fmt.Sprintf("apr_%026d", g.n)
	exp := g.now().Add(10 * time.Minute)
	if g.Approvals == nil {
		g.Approvals = map[string]*gen.Approval{}
	}
	g.Approvals[id] = &gen.Approval{Id: id, Status: gen.ApprovalStatusPending, Summary: "Release withheld value " + req.Body.WithheldId,
		CreatedAt: g.now(), ExpiresAt: exp}
	if g.Admin.Decide != nil {
		if g.WaitResult == nil {
			g.WaitResult = map[string]gen.ApprovalWait{}
		}
		g.WaitResult[id] = g.Admin.Decide(*g.Approvals[id])
	}
	out := gen.RequestContentRelease202JSONResponse{Status: gen.ApprovalRequiredStatusApprovalRequired}
	out.Approval.Id, out.Approval.Summary, out.Approval.ExpiresAt = id, "Release withheld value "+req.Body.WithheldId, exp
	out.Approval.WaitUrl = g.URL() + "/v1/approvals/" + id + "/wait"
	return out, nil
}

// connectionAt finds a connection by id or label; -1 when there is none. g.mu is held.
func (g *Gateway) connectionAt(ref string) int {
	return slices.IndexFunc(g.Connections, func(c gen.Connection) bool { return c.Id == ref || c.Label == ref })
}

// DisableConnection disables a connection and answers the broker-local command that enables it again.
func (g *Gateway) DisableConnection(_ context.Context, req gen.DisableConnectionRequestObject) (gen.DisableConnectionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.connectionAt(req.Connection)
	if i < 0 {
		return gen.DisableConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	c := &g.Connections[i]
	cmd := "kelso-broker connection enable --connection " + c.Id
	c.Status, c.LocalEnableCommand = gen.ConnectionStatusDisabled, &cmd
	return gen.DisableConnection200JSONResponse(*c), nil
}

// RemoveConnection removes a connection after a step-up and answers the broker-local delete command.
func (g *Gateway) RemoveConnection(_ context.Context, req gen.RemoveConnectionRequestObject) (gen.RemoveConnectionResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/remove",
		Params: map[string]string{"connection": req.Connection}}) {
		return gen.RemoveConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.connectionAt(req.Connection)
	if i < 0 {
		return gen.RemoveConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	c := &g.Connections[i]
	cmd := "kelso-broker connection delete --connection " + c.Id
	c.Status, c.LocalDeleteCommand = gen.ConnectionStatusRemoved, &cmd
	return gen.RemoveConnection200JSONResponse(*c), nil
}

// tiers rank the ceiling's access and raw/MCP values, to refuse a widening as the gateway does.
var tiers = map[string]int{"read": 1, "read_write": 2, "deny": 0, "allow": 2}

// NarrowConnectionCeiling stores a narrower ceiling sent with the connection's current ETag; another ETag is a
// conflict and a widening is refused with widening_requires_local.
func (g *Gateway) NarrowConnectionCeiling(_ context.Context, req gen.NarrowConnectionCeilingRequestObject) (gen.NarrowConnectionCeilingResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.connectionAt(req.Connection)
	if i < 0 || g.Connections[i].StoredCeiling == nil || req.Body == nil {
		return gen.NarrowConnectionCeilingdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	c := &g.Connections[i]
	if req.Params.IfMatch != nil && *req.Params.IfMatch != ConnectionETag(*c) {
		return gen.NarrowConnectionCeilingdefaultApplicationProblemPlusJSONResponse{Body: Prob("conflict", 409, "the connection changed"), StatusCode: 409}, nil
	}
	old, next := *c.StoredCeiling, *req.Body
	widens := tiers[string(next.Access)] > tiers[string(old.Access)] || tiers[string(next.Raw)] > tiers[string(old.Raw)] ||
		tiers[string(next.Mcp)] > tiers[string(old.Mcp)] || next.Rate.Rps > old.Rate.Rps || next.Rate.Burst > old.Rate.Burst ||
		next.Rate.Concurrency > old.Rate.Concurrency
	for _, o := range next.Ops {
		widens = widens || !slices.Contains(old.Ops, o)
	}
	// Files: absent is read; absent max_file_bytes is the manifest's cap, wider than any value.
	files := func(f *gen.CeilingFiles) int {
		if f == nil {
			return tiers["read"]
		}
		return tiers[string(*f)]
	}
	widens = widens || files(next.Files) > files(old.Files) || (old.MaxFileBytes != nil &&
		(next.MaxFileBytes == nil || *next.MaxFileBytes > *old.MaxFileBytes))
	if widens {
		return gen.NarrowConnectionCeilingdefaultApplicationProblemPlusJSONResponse{StatusCode: http.StatusBadRequest,
			Body: Prob("invalid_input", 400, "the ceiling widens; widening is local: kelso-broker ceiling apply --connection "+c.Id)}, nil
	}
	ifMatch := ""
	if req.Params.IfMatch != nil {
		ifMatch = *req.Params.IfMatch
	}
	g.Admin.Ceilings, g.Admin.IfMatch = append(g.Admin.Ceilings, next), append(g.Admin.IfMatch, ifMatch)
	c.StoredCeiling = &next
	return gen.NarrowConnectionCeiling200JSONResponse(*c), nil
}

// brokerAt finds a broker by id; -1 when there is none. g.mu is held.
func (g *Gateway) brokerAt(id string) int {
	return slices.IndexFunc(g.Brokers, func(b gen.Broker) bool { return b.Id == id })
}

// GetBroker answers one of Brokers.
func (g *Gateway) GetBroker(_ context.Context, req gen.GetBrokerRequestObject) (gen.GetBrokerResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if i := g.brokerAt(req.Broker); i >= 0 {
		return gen.GetBroker200JSONResponse(g.Brokers[i]), nil
	}
	return gen.GetBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// ApproveBroker approves a pending broker after a step-up over the SAS; the SAS must be the broker's.
func (g *Gateway) ApproveBroker(_ context.Context, req gen.ApproveBrokerRequestObject) (gen.ApproveBrokerResponseObject, error) {
	if req.Body == nil || !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/brokers/{broker}/approve",
		Params: map[string]string{"broker": req.Broker}, Body: map[string]any{"sas": req.Body.Sas}}) {
		return gen.ApproveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.brokerAt(req.Broker)
	if i < 0 || g.Brokers[i].Status != gen.BrokerStatusPending {
		return gen.ApproveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	if req.Body.Sas != g.Brokers[i].Sas {
		return gen.ApproveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "sas"), StatusCode: 400}, nil
	}
	g.Admin.Approved = append(g.Admin.Approved, req.Body.Sas)
	g.Brokers[i].Status = gen.BrokerStatusActive
	return gen.ApproveBroker200JSONResponse(g.Brokers[i]), nil
}

// RevokeBroker revokes a broker after a step-up.
func (g *Gateway) RevokeBroker(_ context.Context, req gen.RevokeBrokerRequestObject) (gen.RevokeBrokerResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/brokers/{broker}/revoke",
		Params: map[string]string{"broker": req.Broker}}) {
		return gen.RevokeBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.brokerAt(req.Broker)
	if i < 0 {
		return gen.RevokeBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Brokers[i].Status = gen.BrokerStatusRevoked
	return gen.RevokeBroker200JSONResponse(g.Brokers[i]), nil
}
