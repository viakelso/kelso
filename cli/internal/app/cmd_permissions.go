package app

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// What agents may do (30 Agent permissions, ADR-0044): show the permission settings, or change them. A change is
// previewed first (what it allows or asks, and whether it loosens), then saved over the version the CLI read
// (If-Match). Tightening applies at once; loosening needs a passkey step-up bound to the exact change, which the
// CLI hands to the browser.

var permissionValues = []string{"allow", "ask", "deny"}

var permissionColumns = []output.Column{
	{Header: "SCOPE", Path: "scope"}, {Header: "SHORTCUT", Path: "shortcut"}, {Header: "READ", Path: "read"},
	{Header: "WRITE", Path: "write"}, {Header: "OUTWARD", Path: "outward"}, {Header: "RISKY ACTIONS", Path: "high_risk"},
	{Header: "SEND AS YOU", Path: "send_as_you"}, {Header: "STEERING", Path: "steering"},
	{Header: "MARKED", Path: "marked"}, {Header: "UNKNOWN", Path: "unknown"}, {Header: "TOOLS", Path: "tool_definitions"}, {Header: "SENSITIVE", Path: "sensitive"}, {Header: "OVERRIDES", Path: "overrides"},
}

func init() {
	register(&command{
		name:    "permissions show",
		summary: "Show what agents may do: the four categories for the workspace and each connection, with per-action overrides",
		examples: []string{
			"kelso permissions show",
			"kelso permissions show --json",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "locale", Kind: argv.String, Help: "language of action labels (en; a locale kelso doesn't ship gives English)"},
		}},
		run: runPermissionsShow,
	})
	register(&command{
		name: "permissions set",
		summary: "Change what agents may do, for the workspace or one connection (loosening needs a passkey step-up " +
			"in the browser; tightening applies at once)",
		examples: []string{
			"kelso permissions set --shortcut approve-writes",
			"kelso permissions set --outward allow --dry-run",
			"kelso permissions set --connection work-mail --outward deny",
			"kelso permissions set --connection github-org --op github.issue.comment.create=allow --op github.repo.delete=deny",
			"kelso permissions set --connection github-org --inherit",
			"kelso permissions set --high-risk-touch group --no-browser",
			"kelso permissions set --steering ask",
			"kelso permissions set --connection work-mail --steering off",
			"kelso permissions set --send-as-you allow",
			"kelso permissions set --connection github-org --marked follow --unknown allow --tool-definitions any",
			"kelso permissions set --connection work-mail --sensitive mark",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "connection", Kind: argv.String, Help: "a connection's label: change its own settings instead of the workspace's"},
			{Name: "shortcut", Kind: argv.String, Values: shortcutNames, Help: "set the four categories (who confirms and how far they reach with them) to a shortcut"},
			{Name: "read", Kind: argv.String, Values: permissionValues, Help: "reads"},
			{Name: "write", Kind: argv.String, Values: permissionValues, Help: "changes inside a service"},
			{Name: "outward", Kind: argv.String, Values: permissionValues, Help: "what other people receive or see"},
			{Name: "high-risk", Kind: argv.String, Values: permissionValues, Help: "risky actions: delete, irreversible changes, granting access"},
			{Name: "high-risk-touch", Kind: argv.String, Values: []string{"each", "group"}, Help: "one touch per risky request (each), or approvable in a group"},
			{Name: "send-as-you", Kind: argv.String, Values: permissionValues, Help: "messages and edits an agent sends as you from your own Slack or Mattermost account (not a bot's): with outward, the stricter decides"},
			{Name: "steering", Kind: argv.String, Values: []string{"off", "ask"}, Help: "protection against steering agents through other people's text: ask before sending or publishing after untrusted text (ask), or not (off)"},
			{Name: "marked", Kind: argv.String, Values: []string{"own_choice", "follow"}, Help: "actions marked because they reach further than their category suggests: each needs its own setting (own_choice), or they follow their categories (follow)"},
			{Name: "unknown", Kind: argv.String, Values: []string{"deny", "reads", "reads_ask", "allow"}, Help: "requests kelso doesn't recognise: refuse them, allow reads, allow reads and ask for changes, or let both follow the categories (allow). With allow, a change still asks where a single action or a rule on actions is stricter, as kelso can't tell whether it is that action. A rule by path, GraphQL root or tool holds for that door alone; --op or a rule on op.id holds the action back at every door"},
			{Name: "tool-definitions", Kind: argv.String, Values: []string{"pinned", "any"}, Help: "a service's own MCP tools: known only on the definition you reviewed and pinned, or on any definition, also one nobody reviewed"},
			{Name: "sensitive", Kind: argv.String, Values: []string{"hold", "mark"}, Help: "sign-in codes, sign-in links and keys that kelso recognises in what a service returns: held back, or let through to the agent and marked (loosening: whoever tricks the agent can use such a code). kelso marks what it recognises; it can miss some"},
			{Name: "op", Kind: argv.List, Help: "a per-action override, <op id>=allow|ask|deny|inherit (with --connection)"},
			{Name: "inherit", Kind: argv.Bool, Help: "drop the connection's own settings: it follows the workspace's (with --connection)"},
			{Name: "locale", Kind: argv.String, Help: "language of action labels (en; a locale kelso doesn't ship gives English)"},
			{Name: "dry-run", Kind: argv.Bool, Help: "show what the change would do; change nothing"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runPermissionsSet,
	})
}

func (inv *invocation) locale() *api.LocaleQuery {
	if l := inv.str("locale"); l != "" {
		return &l
	}
	return nil
}

// permissionRows is the settings as a table: the workspace, then each connection.
func permissionRows(v *api.PermissionsView) []map[string]any {
	s := v.Settings
	rows := []map[string]any{{"scope": "workspace", "shortcut": v.Shortcut, "read": deref((*string)(s.Read)),
		"write": deref((*string)(s.Write)), "outward": deref((*string)(s.Outward)), "high_risk": deref((*string)(s.HighRisk)),
		"send_as_you": string(v.SendAsYou), "steering": string(v.Steering), "marked": string(v.Marked), "unknown": string(v.Unknown),
		"tool_definitions": string(v.ToolDefinitions), "sensitive": string(v.Sensitive), "overrides": ""}}
	for _, c := range v.Services {
		scope := c.Connection
		if !c.Own {
			scope += " (as workspace)"
		}
		var ovs []string
		for _, o := range c.Overrides {
			name := o.Op
			if o.Label != nil && *o.Label != "" {
				name = *o.Label + " (" + o.Op + ")"
			}
			mark := ""
			if o.ChangedSinceSet {
				mark = ", changed since you set it"
			}
			ovs = append(ovs, name+": "+string(o.Permission)+mark)
		}
		sensitive := string(c.Sensitive)
		if c.SensitiveHeldByRule {
			sensitive += ", some held back by a lock or data rule"
		}
		rows = append(rows, map[string]any{"scope": scope, "shortcut": c.Shortcut, "read": string(c.Permissions["read"]),
			"write": string(c.Permissions["write"]), "outward": string(c.Permissions["outward"]),
			"high_risk": string(c.Permissions["high_risk"]), "send_as_you": string(c.SendAsYou), "steering": string(c.Steering),
			"marked": string(c.Marked), "unknown": string(c.Unknown), "tool_definitions": string(c.ToolDefinitions), "sensitive": sensitive,
			"overrides": strings.Join(ovs, "; ")})
	}
	return rows
}

func runPermissionsShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetPermissionsWithResponse(ctx, &api.GetPermissionsParams{Locale: inv.locale()})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.printPermissions(r.JSON200)
}

// printPermissions prints the view: as JSON in full, as a table one row per scope with the policy's rules noted.
func (inv *invocation) printPermissions(v *api.PermissionsView) error {
	if inv.mode == output.JSON {
		return inv.print(v, nil)
	}
	for _, r := range v.Rules {
		inv.note("policy rule %s (%s) combines with these settings; the most restrictive outcome wins", r.Id, r.Outcome)
	}
	return inv.print(permissionRows(v), permissionColumns)
}

func perm(v string) *api.Permission {
	p := api.Permission(v)
	return &p
}

// applyPermissionFlags changes the settings as the flags say, in place. The settings name a connection by its id.
func (inv *invocation) applyPermissionFlags(ctx context.Context, s *session, st *api.PermissionSettings) error {
	con := inv.str("connection")
	ops := inv.list("op")
	if con == "" && (len(ops) > 0 || inv.flag("inherit")) {
		return clierr.Usage("--op and --inherit change one connection: name it with --connection")
	}
	if con != "" && inv.str("high_risk_touch") != "" {
		return clierr.Usage("--high-risk-touch is the workspace's: leave out --connection")
	}
	cats := map[string]string{"read": inv.str("read"), "write": inv.str("write"), "outward": inv.str("outward"),
		"high_risk": inv.str("high_risk")}
	shortcut := inv.str("shortcut")
	if con == "" {
		if shortcut != "" {
			sc := api.Shortcut(shortcut)
			st.Shortcut, st.Read, st.Write, st.Outward, st.HighRisk, st.ConfirmBy = &sc, nil, nil, nil, nil, nil
			st.Marked, st.Unknown, st.ToolDefinitions, st.Sensitive = nil, nil, nil, nil
		}
		setCats(cats, &st.Read, &st.Write, &st.Outward, &st.HighRisk)
		if t := inv.str("high_risk_touch"); t != "" {
			v := api.PermissionSettingsHighRiskTouch(t)
			st.HighRiskTouch = &v
		}
		if v := inv.str("steering"); v != "" {
			sv := api.Steering(v)
			st.Steering = &sv
		}
		if v := inv.str("send_as_you"); v != "" {
			st.SendAsYou = perm(v)
		} else if shortcut != "" {
			st.SendAsYou = nil // the shortcut sets it
		}
		inv.setReach(&st.Marked, &st.Unknown, &st.ToolDefinitions, &st.Sensitive)
		return nil
	}
	id, err := inv.connectionID(ctx, s, con)
	if err != nil {
		return err
	}
	if st.Services == nil {
		st.Services = &map[string]api.ServicePermissionSettings{}
	}
	svcs := *st.Services
	if inv.flag("inherit") {
		if shortcut != "" || len(ops) > 0 || slices.ContainsFunc([]string{cats["read"], cats["write"], cats["outward"], cats["high_risk"], inv.str("steering"), inv.str("send_as_you"),
			inv.str("marked"), inv.str("unknown"), inv.str("tool_definitions"), inv.str("sensitive")},
			func(s string) bool { return s != "" }) {
			return clierr.Usage("--inherit drops the connection's settings: set nothing else with it")
		}
		delete(svcs, id)
		return nil
	}
	svc := svcs[id]
	if shortcut != "" {
		sc := api.Shortcut(shortcut)
		svc.Shortcut, svc.Read, svc.Write, svc.Outward, svc.HighRisk, svc.ConfirmBy = &sc, nil, nil, nil, nil, nil
		svc.Marked, svc.Unknown, svc.ToolDefinitions, svc.Sensitive = nil, nil, nil, nil
	}
	setCats(cats, &svc.Read, &svc.Write, &svc.Outward, &svc.HighRisk)
	if v := inv.str("steering"); v != "" {
		sv := api.Steering(v)
		svc.Steering = &sv
	}
	if v := inv.str("send_as_you"); v != "" {
		svc.SendAsYou = perm(v)
	} else if shortcut != "" {
		svc.SendAsYou = nil
	}
	inv.setReach(&svc.Marked, &svc.Unknown, &svc.ToolDefinitions, &svc.Sensitive)
	for _, o := range ops {
		op, v, ok := strings.Cut(o, "=")
		if !ok || op == "" || !slices.Contains(append(slices.Clone(permissionValues), "inherit"), v) {
			return clierr.Usage("--op is <op id>=allow|ask|deny|inherit, e.g. github.issue.comment.create=allow")
		}
		if svc.Ops == nil {
			svc.Ops = &map[string]api.OpPermission{}
		}
		if v == "inherit" {
			delete(*svc.Ops, op)
			continue
		}
		// Without categories the gateway records the op's categories now: the override holds for the op as it is.
		(*svc.Ops)[op] = api.OpPermission{Permission: api.Permission(v)}
	}
	if svc.Ops != nil && len(*svc.Ops) == 0 {
		svc.Ops = nil
	}
	svcs[id] = svc
	return nil
}

// setReach sets how far the permissions reach, where a flag says so.
func (inv *invocation) setReach(marked **api.MarkedActions, unknown **api.UnknownRequests, tools **api.ToolDefinitions, sensitive **api.SensitiveText) {
	if v := api.MarkedActions(inv.str("marked")); v != "" {
		*marked = &v
	}
	if v := api.UnknownRequests(inv.str("unknown")); v != "" {
		*unknown = &v
	}
	if v := api.ToolDefinitions(inv.str("tool_definitions")); v != "" {
		*tools = &v
	}
	if v := api.SensitiveText(inv.str("sensitive")); v != "" {
		*sensitive = &v
	}
}

func setCats(cats map[string]string, read, write, outward, high **api.Permission) {
	for name, dst := range map[string]**api.Permission{"read": read, "write": write, "outward": outward, "high_risk": high} {
		if v := cats[name]; v != "" {
			*dst = perm(v)
		}
	}
}

func runPermissionsSet(ctx context.Context, inv *invocation) error {
	changes := []string{"connection", "shortcut", "read", "write", "outward", "high_risk", "high_risk_touch", "steering", "send_as_you",
		"marked", "unknown", "tool_definitions", "sensitive", "op", "inherit"}
	if !slices.ContainsFunc(changes, func(f string) bool { return inv.res.Set[f] }) {
		return clierr.Usage("say what to change: --shortcut, a category (--read, --write, --outward, --high-risk), --high-risk-touch, --steering, --send-as-you, --marked, --unknown, --tool-definitions, --sensitive, or --connection with --op or --inherit")
	}
	if inv.str("connection") != "" && !slices.ContainsFunc(changes[1:], func(f string) bool { return inv.res.Set[f] }) {
		return clierr.Usage("--connection names whose settings change: say what to change too")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	v, err := inv.savePermissions(ctx, s, func(st *api.PermissionSettings) error { return inv.applyPermissionFlags(ctx, s, st) }, "Change what agents may do")
	if err != nil || v == nil {
		return err
	}
	inv.noteOwnValues(v)
	if v.Widening != nil && *v.Widening {
		inv.noteHeldAtBroker(ctx, s, v)
	}
	return inv.printPermissions(v)
}

// noteOwnValues names the connections a change of the workspace's settings doesn't reach, as they have their own values for
// what changed: a tightening leaves them open.
func (inv *invocation) noteOwnValues(v *api.PermissionsView) {
	if inv.str("connection") != "" || v.Settings.Services == nil {
		return
	}
	shortcut := inv.res.Set["shortcut"]
	changed := func(flag string) bool { return inv.res.Set[flag] || shortcut && flag != "steering" }
	names := map[string]string{}
	for _, p := range v.Services {
		if p.ConnectionId != nil {
			names[*p.ConnectionId] = p.Connection
		}
	}
	var keep []string
	for id, s := range *v.Settings.Services {
		four := s.Read != nil && s.Write != nil && s.Outward != nil && s.HighRisk != nil // they decide "Send as you" too
		if changed("read") && s.Read != nil || changed("write") && s.Write != nil || changed("outward") && s.Outward != nil ||
			changed("high_risk") && s.HighRisk != nil || changed("send_as_you") && (s.SendAsYou != nil || four) ||
			changed("steering") && s.Steering != nil || changed("marked") && s.Marked != nil ||
			changed("unknown") && s.Unknown != nil || changed("tool_definitions") && s.ToolDefinitions != nil ||
			changed("sensitive") && s.Sensitive != nil {
			keep = append(keep, cmp.Or(names[id], id))
		}
	}
	if len(keep) == 0 {
		return
	}
	slices.Sort(keep)
	inv.note("This change doesn't reach these connections where they have their own values: %s. Change one with --connection <label>, "+
		"or let it follow the workspace with --connection <label> --inherit.", output.Clean(strings.Join(keep, ", ")))
}

// noteHeldAtBroker says for which connections the settings just loosened allow more than their broker does, and what opens
// them. It says nothing when it can't tell: the settings are saved.
func (inv *invocation) noteHeldAtBroker(ctx context.Context, s *session, v *api.PermissionsView) {
	r, err := s.api().ListConnectionsWithResponse(ctx, &api.ListConnectionsParams{})
	if check(r, err, http.StatusOK) != nil {
		return
	}
	for _, c := range r.JSON200.Items {
		i := slices.IndexFunc(v.Services, func(p api.PermissionService) bool { return p.ConnectionId != nil && *p.ConnectionId == c.Id })
		if i < 0 || c.StoredCeiling == nil || c.LocalCeilingCommand == nil || inv.str("connection") != "" && inv.str("connection") != c.Label && inv.str("connection") != c.Id {
			continue
		}
		held := heldAtBroker(v.Services[i], *c.StoredCeiling)
		if len(held) == 0 {
			continue
		}
		if c.AccountId == nil { // opened before its first sign-in, the broker takes that one on its host only
			inv.note("%s: its broker still doesn't allow %s. Connect the account first; the connection's page then shows how to open it.", c.Label, strings.Join(held, ", "))
			continue
		}
		inv.note("%s: its broker still doesn't allow %s. To open changes, file uploads, requests kelso doesn't "+
			"recognise and the service's own tools, run on the computer where the broker runs: %s", c.Label, strings.Join(held, ", "), *c.LocalCeilingCommand)
	}
}

// heldAtBroker is what settings p let through, with or without a question, and ceiling c doesn't.
func heldAtBroker(p api.PermissionService, c api.Ceiling) []string {
	var held []string
	if c.Access == api.CeilingAccessRead && slices.ContainsFunc([]string{"write", "outward", "high_risk"}, func(k string) bool { return p.Permissions[k] != api.PermissionDeny }) {
		held = append(held, "changes")
	}
	writes := p.Unknown == api.UnknownRequestsAllow || p.Unknown == api.UnknownRequestsReadsAsk
	if c.Raw == api.CeilingRawDeny && p.Unknown != api.UnknownRequestsDeny || c.Raw == api.CeilingRawRead && writes {
		held = append(held, "requests kelso doesn't recognise")
	}
	if c.Mcp != api.CeilingMcpAllow && p.ToolDefinitions == api.ToolDefinitionsAny {
		held = append(held, "the service's own tools")
	}
	return held
}

// savePermissions changes the active permission settings with change: it reads them (and their ETag), previews the
// change, and saves it over the version read, with a passkey step-up when it loosens (what names the change on the
// step-up page). With --dry-run it saves nothing and returns a nil view.
func (inv *invocation) savePermissions(ctx context.Context, s *session, change func(*api.PermissionSettings) error,
	what string) (*api.PermissionsView, error) {
	gr, err := s.admin().GetPermissionsWithResponse(ctx, &api.GetPermissionsParams{Locale: inv.locale()})
	if err := check(gr, err, http.StatusOK); err != nil {
		return nil, err
	}
	etag := gr.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return nil, clierr.New("internal", clierr.ExitOther, "the gateway sent the permission settings without an ETag", "")
	}
	settings := gr.JSON200.Settings
	if err := change(&settings); err != nil {
		return nil, err
	}
	pr, err := s.admin().PreviewPermissionsWithResponse(ctx, &api.PreviewPermissionsParams{Locale: inv.locale()}, settings)
	if err := check(pr, err, http.StatusOK); err != nil {
		return nil, err
	}
	pv := pr.JSON200
	inv.note("If saved: %s", pv.Summary)
	if pv.Widening {
		inv.note("This loosens what agents may do: %s", strings.Join(pv.WideningReasons, "; "))
	}
	keepsNote(inv, pv.KeepsSettings)
	if inv.flag("dry_run") {
		if inv.mode == output.JSON {
			return nil, inv.print(pv, nil)
		}
		inv.note("Nothing was changed (--dry-run).")
		return nil, nil
	}
	params := &api.PutPermissionsParams{IfMatch: &etag, Locale: inv.locale()}
	if pv.Widening {
		// The step-up is bound to the request's query parameters too: the locale, when sent.
		var q map[string]string
		if l := inv.locale(); l != nil {
			q = map[string]string{"locale": *l}
		}
		hdr, err := inv.stepUpIfMatch(ctx, s, http.MethodPut, "/v1/admin/permissions", q, settings, etag,
			fmt.Sprintf("%s (it loosens: %s)", what, strings.Join(pv.WideningReasons, "; ")))
		if err != nil {
			return nil, err
		}
		params.KelsoStepUp = &hdr
	}
	r, err := s.admin().PutPermissionsWithResponse(ctx, params, settings)
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return nil, err
	}
	if r.JSON202 != nil {
		// Held under the two-person rule: the version is stored inactive until another owner or admin approves it.
		return nil, inv.heldChange(r.JSON202)
	}
	v := r.JSON200
	switch {
	case v.Changed != nil && !*v.Changed:
		inv.note("The settings were already so; nothing changed.")
	default:
		inv.note("Saved as policy version %d.", v.Version)
	}
	return v, nil
}
