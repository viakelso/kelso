package fakegw

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// PolicyState is the fake's policy versions and agents. Version 1 is active from the start; a pushed source
// containing "widen" makes a widening version, which activates only with a step-up bound to the activation and its
// If-Match.
type PolicyState struct {
	Versions    []gen.PolicyVersion
	Activations []int // versions activated, in order
	Agents      []gen.Agent
	Bundles     []gen.AccessBundle  // the user's access bundles
	MadeFrom    map[string][]string // the bundles each agent was registered with
	Removed     []string
	Logins      []AgentLogin      // made with CreateAgentLogin
	FailLogin   bool              // CreateAgentLogin fails after its confirmation
	KeyCode     string            // the code with which an agent gets a new key, once
	KeyCodes    map[string]string // such codes of several agents, by agent
	KeyAsked    func()            // runs when a code comes, before it is looked at
	KeyLost     bool              // the answer to a code that was taken doesn't arrive
	KeyLogins   int               // how many logins it has then; 0: one
	NoLimits    bool              // makes logins as a gateway that ignores what may be done on single connections

	CreateAgentProblem *gen.Problem

	// Limits are those of every agent, LimitsVersion their version, and LimitSets what PutAgentLimits was sent and took.
	Limits        gen.AgentLimitsView
	LimitsVersion int
	LimitSets     []gen.AgentLimits
	// BeforeDelete, when set, changes a bundle that is about to be deleted (somebody begins to follow it after the CLI read it).
	BeforeDelete func(*gen.AccessBundle)
	// OnTest, when set, runs while a policy test is answered (a file changing between the test and the push).
	OnTest func()
	// Check is what a policy check answers (a valid draft without findings when zero); Checked and Drafts record
	// the check and draft-rule requests. A draft adds a comment naming the rule to the source it was given, or to
	// the active one.
	Check           gen.PolicyCheck
	Checked         []string
	CheckedFixtures []string // the fixtures sent with a check, in order
	Drafts          []gen.PolicyRuleDraft
	// HoldActivations answers a widening activation with 202 and its approval, as the two-person rule does.
	HoldActivations bool
	// Keeps are the personal connections of other members that a widening version leaves as they are.
	Keeps []string
	// Refuses is why a widening version can't be activated; what DraftPolicyRule answers to trust_shared can.
	Refuses *gen.PersonalRefusal
	// Names are the labels of connections by id, which a version asked for with names has in place of the ids.
	Names map[string]string
}

// named is v as it is answered to a request that asks for names.
func (p *PolicyState) named(v gen.PolicyVersion, names *gen.PolicyNamesQuery) gen.PolicyVersion {
	if names == nil || !*names || v.Source == nil {
		return v
	}
	src := *v.Source
	for id, label := range p.Names {
		src = strings.ReplaceAll(src, id, label)
	}
	v.Source = &src
	return v
}

// CheckPolicy records the source and answers p.Check.
func (g *Gateway) CheckPolicy(_ context.Context, req gen.CheckPolicyRequestObject) (gen.CheckPolicyResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	p.Checked = append(p.Checked, req.Body.Source)
	if req.Body.Fixtures != nil {
		p.CheckedFixtures = append(p.CheckedFixtures, *req.Body.Fixtures)
	}
	out := p.Check
	if !out.Valid && out.Error == nil {
		out.Valid = true
	}
	if out.Lint == nil {
		out.Lint = []gen.PolicyLint{}
	}
	return gen.CheckPolicy200JSONResponse(out), nil
}

const trustSharedMark = "# rule trust_shared"

// DraftPolicyRule records the draft and adds a comment naming the rule.
func (g *Gateway) DraftPolicyRule(_ context.Context, req gen.DraftPolicyRuleRequestObject) (gen.DraftPolicyRuleResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	d := *req.Body
	p.Drafts = append(p.Drafts, d)
	src := ""
	if d.Source != nil {
		src = *d.Source
	} else if a := p.active(); a != nil && a.Source != nil {
		src = *a.Source
	}
	id := string(d.Kind)
	if d.Op != nil {
		id += "-" + *d.Op
	}
	if d.App != nil {
		id += "-" + *d.App
	}
	return gen.DraftPolicyRule200JSONResponse(gen.PolicyDraft{Source: src + "# rule " + id + " on " + deref(d.Connection) + "\n", Rule: id,
		Path: "connections." + deref(d.Connection) + ".rules[0]", Lint: []gen.PolicyLint{}}), nil
}

func (g *Gateway) policyLocked() *PolicyState {
	p := &g.Policy
	if len(p.Versions) == 0 {
		src := "rules: []\n"
		p.Versions = []gen.PolicyVersion{{Version: 1, Active: true, Author: "usr_owner", CreatedAt: g.now(), Hash: "h1", Source: &src}}
	}
	return p
}

func (p *PolicyState) active() *gen.PolicyVersion {
	for i := range p.Versions {
		if p.Versions[i].Active {
			return &p.Versions[i]
		}
	}
	return nil
}

func etagOf(v int) string { return `"v` + strconv.Itoa(v) + `"` }

// ListPolicyVersions lists the versions, newest first.
func (g *Gateway) ListPolicyVersions(context.Context, gen.ListPolicyVersionsRequestObject) (gen.ListPolicyVersionsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	items := make([]gen.PolicyVersion, 0, len(p.Versions))
	for i := len(p.Versions) - 1; i >= 0; i-- {
		items = append(items, p.Versions[i])
	}
	return gen.ListPolicyVersions200JSONResponse{Items: items, Complete: true}, nil
}

// CreatePolicyVersion stores a new inactive version.
func (g *Gateway) CreatePolicyVersion(_ context.Context, req gen.CreatePolicyVersionRequestObject) (gen.CreatePolicyVersionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	src := req.Body.Source
	n := len(p.Versions) + 1
	v := gen.PolicyVersion{Version: n, Author: "usr_owner", CreatedAt: g.now(), Hash: fmt.Sprintf("h%d", n), Source: &src,
		Widening: strings.Contains(src, "widen")}
	if v.Widening {
		v.WideningReasons = &[]string{"rule ask-before-reading (ask) is new or less restrictive"}
		if len(p.Keeps) > 0 {
			v.KeepsSettings = &p.Keeps
		}
		if p.Refuses != nil && !strings.Contains(src, trustSharedMark) {
			no := *p.Refuses
			v.PersonalRefusal = &no
		}
	}
	p.Versions = append(p.Versions, v)
	return gen.CreatePolicyVersion201JSONResponse(v), nil
}

// GetActivePolicy returns the active version with its ETag.
func (g *Gateway) GetActivePolicy(_ context.Context, req gen.GetActivePolicyRequestObject) (gen.GetActivePolicyResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	a := p.active()
	tag := etagOf(a.Version)
	return gen.GetActivePolicy200JSONResponse{Body: p.named(*a, req.Params.Names), Headers: gen.GetActivePolicy200ResponseHeaders{ETag: &tag}}, nil
}

// GetPolicyVersion returns one version.
func (g *Gateway) GetPolicyVersion(_ context.Context, req gen.GetPolicyVersionRequestObject) (gen.GetPolicyVersionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policyLocked()
	if req.Version < 1 || req.Version > len(p.Versions) {
		return gen.GetPolicyVersiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	return gen.GetPolicyVersion200JSONResponse(p.named(p.Versions[req.Version-1], req.Params.Names)), nil
}

// ActivatePolicyVersion activates a version over the If-Match the caller read; a widening one needs a step-up.
func (g *Gateway) ActivatePolicyVersion(_ context.Context, req gen.ActivatePolicyVersionRequestObject) (gen.ActivatePolicyVersionResponseObject, error) {
	fail := func(code string, status int) (gen.ActivatePolicyVersionResponseObject, error) {
		return gen.ActivatePolicyVersiondefaultApplicationProblemPlusJSONResponse{Body: Prob(code, status, ""), StatusCode: status}, nil
	}
	ifMatch := deref(req.Params.IfMatch)
	g.mu.Lock()
	p := g.policyLocked()
	if req.Version < 1 || req.Version > len(p.Versions) {
		g.mu.Unlock()
		return fail("not_found", http.StatusNotFound)
	}
	if ifMatch != etagOf(p.active().Version) {
		g.mu.Unlock()
		return fail("precondition_failed", http.StatusPreconditionFailed)
	}
	if p.Versions[req.Version-1].PersonalRefusal != nil {
		g.mu.Unlock()
		return fail("personal_connection", http.StatusForbidden)
	}
	widening := p.Versions[req.Version-1].Widening
	g.mu.Unlock()
	if widening && !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/policies/{version}/activate",
		Params: map[string]string{"version": strconv.Itoa(req.Version)}, ExpectedVersion: ifMatch}) {
		return fail("step_up_required", http.StatusUnauthorized)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if widening && p.HoldActivations {
		return gen.ActivatePolicyVersion202JSONResponse(g.heldApproval("kelso.policy.activate@1", "Activate policy version "+strconv.Itoa(req.Version))), nil
	}
	for i := range p.Versions {
		p.Versions[i].Active = p.Versions[i].Version == req.Version
	}
	p.Activations = append(p.Activations, req.Version)
	return gen.ActivatePolicyVersion200JSONResponse(p.Versions[req.Version-1]), nil
}

// CreateAgent registers an agent under the calling device.
func (g *Gateway) CreateAgent(_ context.Context, req gen.CreateAgentRequestObject) (gen.CreateAgentResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.Policy.CreateAgentProblem; p != nil {
		return gen.CreateAgentdefaultApplicationProblemPlusJSONResponse{Body: *p, StatusCode: p.Status}, nil
	}
	g.n++
	a := gen.Agent{Id: fmt.Sprintf("agt_%026d", g.n), Name: req.Body.Name, Jkt: req.Body.Jkt, Parent: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: g.now()}
	g.Policy.Agents = append(g.Policy.Agents, a)
	if req.Body.Bundles != nil {
		if g.Policy.MadeFrom == nil {
			g.Policy.MadeFrom = map[string][]string{}
		}
		g.Policy.MadeFrom[a.Id] = *req.Body.Bundles
	}
	return gen.CreateAgent201JSONResponse(a), nil
}

// ListAccessBundles lists the user's bundles.
func (g *Gateway) ListAccessBundles(context.Context, gen.ListAccessBundlesRequestObject) (gen.ListAccessBundlesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListAccessBundles200JSONResponse{Items: append([]gen.AccessBundle{}, g.Policy.Bundles...)}, nil
}

func (g *Gateway) bundleEntries(in []gen.AccessBundleItem) []gen.AccessBundleEntry {
	out := []gen.AccessBundleEntry{}
	for _, it := range in {
		e := gen.AccessBundleEntry{Connection: it.Connection, State: gen.AccessBundleEntryStateRemoved}
		for _, c := range g.Connections {
			if c.Id == it.Connection || c.Label == it.Connection {
				label := c.Label
				e = gen.AccessBundleEntry{Connection: c.Id, Label: &label, State: gen.AccessBundleEntryStateUsable}
			}
		}
		out = append(out, e)
	}
	return out
}

// CreateAccessBundle saves a bundle.
func (g *Gateway) CreateAccessBundle(_ context.Context, req gen.CreateAccessBundleRequestObject) (gen.CreateAccessBundleResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	b := gen.AccessBundle{Id: fmt.Sprintf("bdl_%026d", g.n), Name: req.Body.Name, Description: req.Body.Description, Version: 1, Followers: []gen.BundleFollower{},
		Entries: g.bundleEntries(req.Body.Entries), Agents: []gen.NamedRef{}, CreatedAt: g.now(), UpdatedAt: g.now()}
	g.Policy.Bundles = append(g.Policy.Bundles, b)
	return gen.CreateAccessBundle201JSONResponse(b), nil
}

// UpdateAccessBundle replaces a bundle that is still at the version named. Adding to one that logins follow takes a step-up.
func (g *Gateway) UpdateAccessBundle(_ context.Context, req gen.UpdateAccessBundleRequestObject) (gen.UpdateAccessBundleResponseObject, error) {
	var h *string
	if req.Params.KelsoStepUp != nil {
		h = ptr(string(*req.Params.KelsoStepUp))
	}
	var body any
	raw, _ := json.Marshal(req.Body)
	_ = json.Unmarshal(raw, &body)
	confirmed := g.checkStepUp(h, kelso.StepUpRequest{Method: http.MethodPut, Route: "/v1/me/access-bundles/{bundle}", Params: map[string]string{"bundle": req.Bundle}, Body: body})
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.Policy.Bundles {
		b := &g.Policy.Bundles[i]
		if b.Id != req.Bundle || b.Version != req.Body.Version {
			continue
		}
		adds := slices.ContainsFunc(g.bundleEntries(req.Body.Entries), func(e gen.AccessBundleEntry) bool {
			return !slices.ContainsFunc(b.Entries, func(was gen.AccessBundleEntry) bool { return was.Connection == e.Connection })
		})
		if adds && len(b.Followers) > 0 && !confirmed {
			return gen.UpdateAccessBundledefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 403, ""), StatusCode: 403}, nil
		}
		b.Name, b.Description, b.Entries, b.Version = req.Body.Name, req.Body.Description, g.bundleEntries(req.Body.Entries), b.Version+1
		return gen.UpdateAccessBundle200JSONResponse(*b), nil
	}
	return gen.UpdateAccessBundledefaultApplicationProblemPlusJSONResponse{Body: Prob("conflict", 409, "changed since"), StatusCode: 409}, nil
}

// DeleteAccessBundle deletes a bundle, for the followers that the request names.
func (g *Gateway) DeleteAccessBundle(_ context.Context, req gen.DeleteAccessBundleRequestObject) (gen.DeleteAccessBundleResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, b := range g.Policy.Bundles {
		if b.Id == req.Bundle {
			if g.Policy.BeforeDelete != nil {
				g.Policy.BeforeDelete(&g.Policy.Bundles[i])
				b = g.Policy.Bundles[i]
			}
			named := func(in *[]string, id string) bool { return in != nil && slices.Contains(*in, id) }
			if slices.ContainsFunc(b.Followers, func(f gen.BundleFollower) bool {
				return !named(req.Params.Followers, f.Id) || f.OnlyThis && !named(req.Params.OnlyThis, f.Id)
			}) {
				return gen.DeleteAccessBundledefaultApplicationProblemPlusJSONResponse{Body: Prob("conflict", 409, "look at it again"), StatusCode: 409}, nil
			}
			g.Policy.Bundles = append(g.Policy.Bundles[:i], g.Policy.Bundles[i+1:]...)
			return gen.DeleteAccessBundle204Response{}, nil
		}
	}
	return gen.DeleteAccessBundledefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// ListAgents lists the agents.
func (g *Gateway) ListAgents(context.Context, gen.ListAgentsRequestObject) (gen.ListAgentsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListAgents200JSONResponse{Items: append([]gen.Agent{}, g.Policy.Agents...), Complete: true}, nil
}

// DeleteAgent removes an agent.
func (g *Gateway) DeleteAgent(_ context.Context, req gen.DeleteAgentRequestObject) (gen.DeleteAgentResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, a := range g.Policy.Agents {
		if a.Id == req.Agent {
			g.Policy.Agents = append(g.Policy.Agents[:i], g.Policy.Agents[i+1:]...)
			g.Policy.Removed = append(g.Policy.Removed, a.Id)
			return gen.DeleteAgent204Response{}, nil
		}
	}
	return gen.DeleteAgentdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// AgentLogin is a login of an agent's own that the fake made.
type AgentLogin struct {
	Agent string
	Body  gen.CreateAgentLoginJSONRequestBody
}

func familyOf(ctx context.Context) string { f, _ := ctx.Value(familyKey{}).(string); return f }

// CreateAgentLogin gives a registered agent families of its own after a step-up by the login that asks.
func (g *Gateway) CreateAgentLogin(ctx context.Context, req gen.CreateAgentLoginRequestObject) (gen.CreateAgentLoginResponseObject, error) {
	refuse := func(code string, status int) (gen.CreateAgentLoginResponseObject, error) {
		return gen.CreateAgentLogindefaultApplicationProblemPlusJSONResponse{Body: Prob(code, status, ""), StatusCode: status}, nil
	}
	var h *string
	if req.Params.KelsoStepUp != nil {
		h = ptr(string(*req.Params.KelsoStepUp))
	}
	var body any
	raw, _ := json.Marshal(req.Body)
	_ = json.Unmarshal(raw, &body)
	if !g.checkStepUp(h, kelso.StepUpRequest{Method: http.MethodPost, Route: "/v1/agents/{agent}/login", Params: map[string]string{"agent": req.Agent}, Body: body}) {
		return refuse("step_up_required", http.StatusForbidden)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.Policy.Agents, func(a gen.Agent) bool { return a.Id == req.Agent })
	if i < 0 {
		return refuse("not_found", http.StatusNotFound)
	}
	if g.Policy.FailLogin {
		return refuse("internal", http.StatusInternalServerError)
	}
	a := &g.Policy.Agents[i]
	a.Parent = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	g.Policy.Logins = append(g.Policy.Logins, AgentLogin{Agent: a.Id, Body: *req.Body})
	reach := gen.LoginReachAll
	if req.Body.Connections != nil {
		reach = gen.LoginReachFixed
	}
	var follows *[]gen.NamedRef
	if req.Body.Follow != nil {
		reach, follows = gen.LoginReachBundles, &[]gen.NamedRef{}
		for _, f := range *req.Body.Follow {
			j := slices.IndexFunc(g.Policy.Bundles, func(b gen.AccessBundle) bool { return b.Id == f.Bundle && b.Version == f.Version })
			if j < 0 {
				return refuse("conflict", http.StatusConflict)
			}
			b := &g.Policy.Bundles[j]
			b.Followers = append(b.Followers, gen.BundleFollower{Id: a.Id, Name: a.Name, OnlyThis: req.Body.Connections == nil && len(*req.Body.Follow) == 1, Loses: []string{}})
			*follows = append(*follows, gen.NamedRef{Id: b.Id, Name: b.Name})
		}
	}
	out := gen.CreateAgentLogin201JSONResponse{Agent: *a, Connections: req.Body.Connections, Reach: reach, Follows: follows, RefreshTokens: map[string]string{},
		Scopes: []string{"ops:read"}, Session: ptr("ws_aaaaaaaaaaaaaaaaaaaaaaaaaa"), UntilEnded: req.Body.UntilEnded != nil && *req.Body.UntilEnded}
	if !g.Policy.NoLimits {
		out.May = req.Body.May
	}
	if v := req.Body.Ttl; v != nil {
		d, err := time.ParseDuration(*v)
		if err != nil || d > 720*time.Hour {
			return refuse("invalid_input", http.StatusBadRequest)
		}
		out.ExpiresAt = ptr(g.now().Add(d))
	}
	for name, resource := range map[string]string{"api": kelso.ResourceAPI, "mcp": kelso.ResourceMCP} {
		if r := req.Body.Resources; r == nil || slices.Contains(*r, gen.CreateAgentLoginJSONBodyResources(name)) {
			g.n++
			_, out.RefreshTokens[resource] = g.issue(a.Jkt, resource, fmt.Sprintf("fam_%d", g.n))
		}
	}
	return out, nil
}

// BindAgentKey gives an agent that waits for a key new logins, as many as PolicyState.KeyLogins says, once for its code.
func (g *Gateway) BindAgentKey(ctx context.Context, req gen.BindAgentKeyRequestObject) (gen.BindAgentKeyResponseObject, error) {
	if asked := g.Policy.KeyAsked; asked != nil {
		asked()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.Policy.Agents, func(a gen.Agent) bool { return a.Id == req.Agent })
	code := cmp.Or(g.Policy.KeyCodes[req.Agent], g.Policy.KeyCode)
	if i < 0 || code == "" || req.Body.Code != code {
		return gen.BindAgentKeydefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "code: it is wrong"), StatusCode: 400}, nil
	}
	a := &g.Policy.Agents[i]
	a.Jkt, _ = ctx.Value(ctxKey{}).(string)
	g.Policy.KeyCode = ""
	delete(g.Policy.KeyCodes, req.Agent)
	if g.Policy.KeyLost {
		return nil, errors.New("fakegw: the answer is lost")
	}
	out := gen.BindAgentKey200JSONResponse{}
	for range max(1, g.Policy.KeyLogins) {
		g.n++
		l := gen.AgentLogin{Agent: *a, RefreshTokens: map[string]string{}, Scopes: []string{"ops:read"}, Session: ptr("ws_aaaaaaaaaaaaaaaaaaaaaaaaaa")}
		_, l.RefreshTokens[kelso.ResourceAPI] = g.issue(a.Jkt, kelso.ResourceAPI, fmt.Sprintf("fam_%d", g.n))
		out.Logins = append(out.Logins, l)
	}
	return out, nil
}

// ListSignedInDevices lists the user's devices and agents: the top level only, as the gateway.
func (g *Gateway) ListSignedInDevices(ctx context.Context, _ gen.ListSignedInDevicesRequestObject) (gen.ListSignedInDevicesResponseObject, error) {
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		return gen.ListSignedInDevicesdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListSignedInDevices200JSONResponse{Items: append([]gen.SignedInDevice{}, g.SignedIn...)}, nil
}

// RevokeSignedInDevice signs a device out (with its agents) or removes an agent.
func (g *Gateway) RevokeSignedInDevice(ctx context.Context, req gen.RevokeSignedInDeviceRequestObject) (gen.RevokeSignedInDeviceResponseObject, error) {
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		return gen.RevokeSignedInDevicedefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	kept := g.SignedIn[:0]
	found := false
	for _, d := range g.SignedIn {
		if d.Id == req.Principal || (d.Parent != nil && *d.Parent == req.Principal) {
			found = true
			continue
		}
		kept = append(kept, d)
	}
	g.SignedIn = kept
	if !found {
		return gen.RevokeSignedInDevicedefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	return gen.RevokeSignedInDevice204Response{}, nil
}

// keep changes the access of a signed-in device or agent, as the gateway: the top level only.
func (g *Gateway) keep(ctx context.Context, holder string, untilEnded *bool) (gen.AccessEnd, *gen.Problem, int) {
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		p := Prob("insufficient_scope", 403, "")
		return gen.AccessEnd{}, &p, 403
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, d := range g.SignedIn {
		if d.Id != holder || d.Access == nil {
			continue
		}
		end := gen.AccessEnd{UntilEnded: d.Access.UntilEnded}
		if untilEnded != nil {
			end.UntilEnded = *untilEnded
		}
		if !end.UntilEnded {
			at := g.now().Add(30 * 24 * time.Hour)
			end.EndsAt, end.UnlessUsed = &at, true
		}
		g.SignedIn[i].Access = &end
		return end, nil, 0
	}
	p := Prob("not_found", 404, "")
	return gen.AccessEnd{}, &p, 404
}

// stateWithoutAgent records the statement on a device the fake lists: for the top level only, as the gateway.
func (g *Gateway) stateWithoutAgent(ctx context.Context, device string, stated bool) (gen.Problem, int) {
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		return Prob("insufficient_scope", 403, ""), 403
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, d := range g.SignedIn {
		if d.Id != device || d.Kind != gen.SignedInDeviceKindDevice {
			continue
		}
		g.SignedIn[i].WithoutAgentAt = nil
		if stated {
			at := g.now()
			g.SignedIn[i].WithoutAgentAt = &at
		}
		return gen.Problem{}, 0
	}
	return Prob("not_found", 404, ""), 404
}

// StateDeviceWithoutAgent states that no AI agent is behind a device.
func (g *Gateway) StateDeviceWithoutAgent(ctx context.Context, req gen.StateDeviceWithoutAgentRequestObject) (gen.StateDeviceWithoutAgentResponseObject, error) {
	p, status := Prob("step_up_required", 401, ""), 401
	if g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "PUT", Route: "/v1/me/devices/{principal}/without_agent",
		Params: map[string]string{"principal": req.Principal}}) {
		p, status = g.stateWithoutAgent(ctx, req.Principal, true)
	}
	if status != 0 {
		return gen.StateDeviceWithoutAgentdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: status}, nil
	}
	return gen.StateDeviceWithoutAgent204Response{}, nil
}

// WithdrawDeviceWithoutAgent takes the statement back.
func (g *Gateway) WithdrawDeviceWithoutAgent(ctx context.Context, req gen.WithdrawDeviceWithoutAgentRequestObject) (gen.WithdrawDeviceWithoutAgentResponseObject, error) {
	if p, status := g.stateWithoutAgent(ctx, req.Principal, false); status != 0 {
		return gen.WithdrawDeviceWithoutAgentdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: status}, nil
	}
	return gen.WithdrawDeviceWithoutAgent204Response{}, nil
}

// KeepAccess counts as a use of an access now.
func (g *Gateway) KeepAccess(ctx context.Context, req gen.KeepAccessRequestObject) (gen.KeepAccessResponseObject, error) {
	end, p, status := g.keep(ctx, req.Holder, nil)
	if p != nil {
		return gen.KeepAccessdefaultApplicationProblemPlusJSONResponse{Body: *p, StatusCode: status}, nil
	}
	return gen.KeepAccess200JSONResponse(end), nil
}

// KeepAccessUntilEnded keeps an access until its person ends it.
func (g *Gateway) KeepAccessUntilEnded(ctx context.Context, req gen.KeepAccessUntilEndedRequestObject) (gen.KeepAccessUntilEndedResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "PUT", Route: "/v1/me/accesses/{holder}/until_ended",
		Params: map[string]string{"holder": req.Holder}}) {
		return gen.KeepAccessUntilEndeddefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	yes := true
	end, p, status := g.keep(ctx, req.Holder, &yes)
	if p != nil {
		return gen.KeepAccessUntilEndeddefaultApplicationProblemPlusJSONResponse{Body: *p, StatusCode: status}, nil
	}
	return gen.KeepAccessUntilEnded200JSONResponse(end), nil
}

// RemoveChosenEnd takes a chosen end off an agent's login.
func (g *Gateway) RemoveChosenEnd(_ context.Context, req gen.RemoveChosenEndRequestObject) (gen.RemoveChosenEndResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/me/accesses/{holder}/chosen_end",
		Params: map[string]string{"holder": req.Holder}}) {
		return gen.RemoveChosenEnddefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.SignedIn {
		if d := &g.SignedIn[i]; d.Id == req.Holder && d.Access != nil && d.Access.Chosen != nil {
			at := time.Now().Add(30 * 24 * time.Hour)
			d.Access = &gen.AccessEnd{EndsAt: &at, UnlessUsed: true}
			return gen.RemoveChosenEnd200JSONResponse(*d.Access), nil
		}
	}
	return gen.RemoveChosenEnddefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

func (p *PolicyState) limitsETag() *string {
	tag := strconv.Quote("v" + strconv.Itoa(p.LimitsVersion))
	return &tag
}

// GetAgentLimits answers the limits that a test set.
func (g *Gateway) GetAgentLimits(ctx context.Context, _ gen.GetAgentLimitsRequestObject) (gen.GetAgentLimitsResponseObject, error) {
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		return gen.GetAgentLimitsdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.GetAgentLimits200JSONResponse{Body: g.Policy.Limits, Headers: gen.GetAgentLimits200ResponseHeaders{ETag: g.Policy.limitsETag()}}, nil
}

// PutAgentLimits replaces them. Here only the two changes for the whole agent count as more: changing things again, and every connection.
func (g *Gateway) PutAgentLimits(ctx context.Context, req gen.PutAgentLimitsRequestObject) (gen.PutAgentLimitsResponseObject, error) {
	refuse := func(code string, status int) (gen.PutAgentLimitsResponseObject, error) {
		return gen.PutAgentLimitsdefaultApplicationProblemPlusJSONResponse{Body: Prob(code, status, ""), StatusCode: status}, nil
	}
	if top, _ := ctx.Value(topKey{}).(bool); !top {
		return refuse("insufficient_scope", 403)
	}
	g.mu.Lock()
	now, etag := g.Policy.Limits, *g.Policy.limitsETag()
	g.mu.Unlock()
	if req.Params.IfMatch == nil || *req.Params.IfMatch != etag {
		return refuse("conflict", 409)
	}
	if req.Body.Connections != nil && slices.ContainsFunc(*req.Body.Connections, func(c string) bool { return !strings.HasPrefix(c, "con_") }) {
		return refuse("invalid_input", 400)
	}
	more := now.ReadOnly && !req.Body.ReadOnly || now.Connections != nil && req.Body.Connections == nil
	if more && !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "PUT", Route: "/v1/agents/{agent}/limits",
		Params: map[string]string{"agent": req.Agent}, Body: req.Body, ExpectedVersion: etag}) {
		return refuse("step_up_required", 401)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Policy.LimitSets = append(g.Policy.LimitSets, *req.Body)
	g.Policy.Limits = gen.AgentLimitsView{Connections: req.Body.Connections, May: req.Body.May, ReadOnly: req.Body.ReadOnly}
	g.Policy.LimitsVersion++
	return gen.PutAgentLimits200JSONResponse{Body: g.Policy.Limits, Headers: gen.PutAgentLimits200ResponseHeaders{ETag: g.Policy.limitsETag()}}, nil
}

// SeeEndedAccess takes nothing off: the CLI doesn't ask for it.
func (g *Gateway) SeeEndedAccess(context.Context, gen.SeeEndedAccessRequestObject) (gen.SeeEndedAccessResponseObject, error) {
	return gen.SeeEndedAccess204Response{}, nil
}

// KeepAccessWhileUsed lets an access end again when it isn't used.
func (g *Gateway) KeepAccessWhileUsed(ctx context.Context, req gen.KeepAccessWhileUsedRequestObject) (gen.KeepAccessWhileUsedResponseObject, error) {
	no := false
	end, p, status := g.keep(ctx, req.Holder, &no)
	if p != nil {
		return gen.KeepAccessWhileUseddefaultApplicationProblemPlusJSONResponse{Body: *p, StatusCode: status}, nil
	}
	return gen.KeepAccessWhileUsed200JSONResponse(end), nil
}
