package fakegw

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// PermState is the fake's permission settings. They start at trusted-writes (version 1). A change that moves one of
// the workspace's four categories toward allow, or allows any per-action override, is a loosening: it saves only
// with a step-up bound to the PUT, its body and If-Match.
type PermState struct {
	Version  int
	Settings gen.PermissionSettings
	Puts     []gen.PermissionSettings // saved settings, in order
	Previews []gen.PermissionSettings
	Locales  []string // the locale of every request
	// HoldWidenings answers a loosening with 202 and its approval, as the two-person rule does.
	HoldWidenings bool
	// Keeps are the personal connections of other members that a loosening leaves as they are.
	Keeps []string
	// Fresh: the workspace has no policy yet; the settings are the defaults, version 0.
	Fresh bool
}

func permOf(v string) *gen.Permission {
	p := gen.Permission(v)
	return &p
}

var shortcutFour = map[gen.Shortcut][4]string{
	"read-only": {"allow", "deny", "deny", "deny"}, "approve-writes": {"allow", "ask", "ask", "ask"},
	"reviewer-assisted": {"allow", "ask", "ask", "ask"}, "trusted-writes": {"allow", "allow", "ask", "ask"},
	"full-access": {"allow", "allow", "allow", "allow"},
}

func (g *Gateway) permsLocked() *PermState {
	p := &g.Perms
	if p.Version == 0 && p.Settings.Read == nil {
		if !p.Fresh {
			p.Version = 1
		}
		p.Settings = gen.PermissionSettings{Read: permOf("allow"), Write: permOf("allow"), Outward: permOf("ask"), HighRisk: permOf("ask")}
		t := gen.PermissionSettingsHighRiskTouch("each")
		p.Settings.HighRiskTouch = &t
	}
	return p
}

// written expands the workspace's shortcut, as the gateway writes the settings out.
func written(s gen.PermissionSettings) gen.PermissionSettings {
	if s.Shortcut != nil {
		four := shortcutFour[*s.Shortcut]
		for i, dst := range []**gen.Permission{&s.Read, &s.Write, &s.Outward, &s.HighRisk} {
			if *dst == nil {
				*dst = permOf(four[i])
			}
		}
		if *s.Shortcut == "full-access" {
			r := reach{"follow", "allow", "any", "mark"}
			s.Marked, s.Unknown, s.ToolDefinitions = cmp.Or(s.Marked, &r.marked), cmp.Or(s.Unknown, &r.unknown), cmp.Or(s.ToolDefinitions, &r.tools)
			s.Sensitive = cmp.Or(s.Sensitive, &r.sensitive)
		}
		s.Shortcut = nil
	}
	return s
}

func rank(p *gen.Permission) int {
	switch {
	case p == nil:
		return 0
	case *p == "allow":
		return 0
	case *p == "ask":
		return 1
	}
	return 2
}

// loosens is the fake's widening check.
func loosens(prev, next gen.PermissionSettings) []string {
	var out []string
	for i, pair := range [][2]*gen.Permission{{prev.Read, next.Read}, {prev.Write, next.Write}, {prev.Outward, next.Outward}, {prev.HighRisk, next.HighRisk}} {
		if rank(pair[1]) < rank(pair[0]) {
			out = append(out, fmt.Sprintf("permissions.%s is looser", []string{"read", "write", "outward", "high_risk"}[i]))
		}
	}
	if steeringOf(next.Steering) == "off" && steeringOf(prev.Steering) == "ask" {
		out = append(out, "permissions.steering is off")
	}
	if next.SendAsYou != nil && rank(next.SendAsYou) < rank(sendAsYouOf(prev.SendAsYou)) {
		out = append(out, "permissions.send_as_you is looser")
	}
	was, is := reachOf(prev), reachOf(next)
	if is.marked == "follow" && was.marked != "follow" {
		out = append(out, "permissions.marked lets actions that reach further than usual, such as a search over everything, follow their categories")
	}
	if order := []gen.UnknownRequests{"deny", "reads", "reads_ask", "allow"}; slices.Index(order, is.unknown) > slices.Index(order, was.unknown) {
		out = append(out, "permissions.unknown is looser")
	}
	if is.tools == "any" && was.tools != "any" {
		out = append(out, "permissions.tool_definitions lets tools run on any definition, reviewed or not")
	}
	if is.sensitive == "mark" && was.sensitive != "mark" {
		out = append(out, "permissions.sensitive lets sign-in codes, links and keys that kelso recognises reach agents, marked, in files too, and opens a service's own tools that are closed because kelso can't filter them as well")
	}
	if next.Services != nil {
		for label, s := range *next.Services {
			if s.Tools != nil {
				var was map[string]string
				if prev.Services != nil && (*prev.Services)[label].Tools != nil {
					was = *(*prev.Services)[label].Tools
				}
				for name, h := range *s.Tools {
					if was[name] != h {
						out = append(out, fmt.Sprintf("permissions for %s: tool %s is pinned", label, name))
					}
				}
			}
			if s.Ops == nil {
				continue
			}
			for id, o := range *s.Ops {
				if o.Permission == "allow" {
					out = append(out, fmt.Sprintf("permissions for %s: %s is allowed", label, id))
				}
			}
		}
	}
	return out
}

// sendAsYouOf is "Send as you" as set, ask when not (the fake doesn't derive it from a shortcut).
func sendAsYouOf(v *gen.Permission) *gen.Permission {
	if v == nil {
		ask := gen.Permission("ask")
		return &ask
	}
	return v
}

// steeringOf is the protection against steering as set: off unless ask.
func steeringOf(v *gen.Steering) gen.Steering {
	if v != nil && *v == gen.SteeringAsk {
		return gen.SteeringAsk
	}
	return gen.SteeringOff
}

// reach is how far the permissions reach, the defaults where nothing is set.
type reach struct {
	marked    gen.MarkedActions
	unknown   gen.UnknownRequests
	tools     gen.ToolDefinitions
	sensitive gen.SensitiveText
}

func reachOf(s gen.PermissionSettings) reach {
	r := reach{"own_choice", "deny", "pinned", "hold"}
	if s.Marked != nil {
		r.marked = *s.Marked
	}
	if s.Unknown != nil {
		r.unknown = *s.Unknown
	}
	if s.ToolDefinitions != nil {
		r.tools = *s.ToolDefinitions
	}
	if s.Sensitive != nil {
		r.sensitive = *s.Sensitive
	}
	return r
}

func (g *Gateway) permView(p *PermState) gen.PermissionsView {
	v := gen.PermissionsView{Version: p.Version, Settings: p.Settings, Shortcut: "custom", Steering: steeringOf(p.Settings.Steering),
		SendAsYou: *sendAsYouOf(p.Settings.SendAsYou), Services: []gen.PermissionService{}, Rules: []gen.PermissionRule{}}
	s := p.Settings
	r := reachOf(s)
	v.Marked, v.Unknown, v.ToolDefinitions, v.Sensitive = r.marked, r.unknown, r.tools, r.sensitive
	for name, four := range shortcutFour {
		if s.Read != nil && s.Write != nil && s.Outward != nil && s.HighRisk != nil && string(*s.Read) == four[0] &&
			string(*s.Write) == four[1] && string(*s.Outward) == four[2] && string(*s.HighRisk) == four[3] && name != "reviewer-assisted" &&
			(name == "full-access" || r == reach{"own_choice", "deny", "pinned", "hold"}) {
			v.Shortcut = string(name)
		}
	}
	for _, c := range g.Connections { // each with the workspace's: the fake doesn't work out a connection's own
		four := map[string]gen.Permission{}
		for k, p := range map[string]*gen.Permission{"read": s.Read, "write": s.Write, "outward": s.Outward, "high_risk": s.HighRisk} {
			if p != nil {
				four[k] = *p
			}
		}
		v.Services = append(v.Services, gen.PermissionService{Connection: c.Label, ConnectionId: &c.Id, Connector: &c.Connector, Permissions: four,
			ConfirmBy: map[string][]string{}, Overrides: []gen.PermissionOverride{}, SendAsYou: v.SendAsYou, Shortcut: v.Shortcut, Steering: v.Steering,
			Marked: r.marked, Unknown: r.unknown, ToolDefinitions: r.tools, Sensitive: r.sensitive})
	}
	return v
}

func etagPerm(v int) string {
	if v == 0 {
		return `"none"`
	}
	return fmt.Sprintf(`"p%d"`, v)
}

func (g *Gateway) GetPermissions(_ context.Context, req gen.GetPermissionsRequestObject) (gen.GetPermissionsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.permsLocked()
	p.Locales = append(p.Locales, deref(req.Params.Locale))
	et := etagPerm(p.Version)
	return gen.GetPermissions200JSONResponse{Body: g.permView(p), Headers: gen.GetPermissions200ResponseHeaders{ETag: &et}}, nil
}

// byName is a connection that the settings name by something else than its id, as the gateway refuses it; "" when none is.
func byName(s gen.PermissionSettings) string {
	if s.Services != nil {
		for k := range *s.Services {
			if !strings.HasPrefix(k, "con_") {
				return k
			}
		}
	}
	return ""
}

// shown is reasons with the connections' names in place of their ids, as the gateway answers them.
func (g *Gateway) shown(reasons []string) []string {
	out := []string{}
	for _, r := range reasons {
		for _, c := range g.Connections {
			r = strings.ReplaceAll(r, c.Id, c.Connector+"@"+c.Label)
		}
		out = append(out, r)
	}
	return out
}

func (g *Gateway) PreviewPermissions(_ context.Context, req gen.PreviewPermissionsRequestObject) (gen.PreviewPermissionsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.permsLocked()
	p.Previews = append(p.Previews, *req.Body)
	p.Locales = append(p.Locales, deref(req.Params.Locale))
	if byName(*req.Body) != "" {
		return gen.PreviewPermissionsdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	next := written(*req.Body)
	reasons := g.shown(loosens(p.Settings, next))
	var keeps *[]string
	if len(reasons) > 0 && len(p.Keeps) > 0 {
		keeps = &p.Keeps
	}
	return gen.PreviewPermissions200JSONResponse{KeepsSettings: keeps, Summary: "Agents can read without asking.", Shortcut: "custom", Steering: steeringOf(next.Steering),
		SendAsYou: gen.PermissionCategory{Category: "send_as_you", Name: "Send as you", Permission: *sendAsYouOf(next.SendAsYou)},
		Widening:  len(reasons) > 0, WideningReasons: reasons, Settings: next,
		Categories: []gen.PermissionCategory{}, Services: []gen.PermissionServicePreview{}}, nil
}

func (g *Gateway) PutPermissions(_ context.Context, req gen.PutPermissionsRequestObject) (gen.PutPermissionsResponseObject, error) {
	fail := func(code string, status int) (gen.PutPermissionsResponseObject, error) {
		return gen.PutPermissionsdefaultApplicationProblemPlusJSONResponse{Body: Prob(code, status, ""), StatusCode: status}, nil
	}
	ifMatch := deref(req.Params.IfMatch)
	g.mu.Lock()
	p := g.permsLocked()
	if ifMatch != etagPerm(p.Version) {
		g.mu.Unlock()
		return fail("conflict", http.StatusConflict)
	}
	next := written(*req.Body)
	reasons := g.shown(loosens(p.Settings, next))
	g.mu.Unlock()
	if byName(*req.Body) != "" {
		return fail("invalid_input", http.StatusBadRequest)
	}
	raw, _ := json.Marshal(req.Body)
	var body any
	_ = json.Unmarshal(raw, &body)
	params := map[string]string{} // the query parameters, as the gateway binds them
	if l := deref(req.Params.Locale); l != "" {
		params["locale"] = l
	}
	if len(reasons) > 0 && !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/permissions",
		Params: params, Body: body, ExpectedVersion: ifMatch}) {
		return fail("step_up_required", http.StatusUnauthorized)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(reasons) > 0 && p.HoldWidenings {
		return gen.PutPermissions202JSONResponse(g.heldApproval("kelso.policy.activate@1", "Change the permission settings")), nil
	}
	p.Version++
	p.Settings = next
	p.Puts = append(p.Puts, *req.Body)
	v := g.permView(p)
	changed, widening := true, len(reasons) > 0
	v.Changed, v.Widening = &changed, &widening
	if widening {
		v.WideningReasons = &reasons
	}
	et := etagPerm(p.Version)
	return gen.PutPermissions200JSONResponse{Body: v, Headers: gen.PutPermissions200ResponseHeaders{ETag: &et}}, nil
}
