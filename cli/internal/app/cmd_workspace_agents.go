package app

import (
	"cmp"
	"context"
	"net/http"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// The agents that belong to the workspace (05 Agents of the workspace), for an owner or admin after kelso login --admin. What
// gives one more is a passkey step-up; what only takes away isn't.

var workspaceAgentColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "CONNECTIONS", Path: "connections"}, {Header: "LAST USED", Path: "last_used_at"},
	{Header: "STATE", Path: "state"}, {Header: "RESPONSIBLE", Path: "responsible"},
}

var givenFlags = []argv.Flag{
	{Name: "connections", Kind: argv.String, Help: "comma-separated names or ids of the shared connections it may use, or `all-shared` for every shared one, also those made later"},
	{Name: "read-only", Kind: argv.Each, Help: "one of these connections on which it may only read; repeat it for several"},
}

func init() {
	agentArg := []argv.Arg{{Name: "agent", Required: true}}
	register(&command{
		name:     "team agent list",
		summary:  "List the agents that belong to the workspace and to no person, and whom to ask about each",
		examples: []string{"kelso team agent list", "kelso team agent list --json"},
		run:      runWorkspaceAgentList,
	})
	register(&command{
		name: "team agent add",
		summary: "Make an agent that belongs to the workspace (step-up): for automation that has to outlast a person. It uses shared " +
			"connections only, and goes on when whoever made it leaves",
		examples: []string{
			"kelso team agent add --name nightly --connections github,jira --out ~/.config/kelso-agent-nightly",
			"kelso team agent add --name digest --connections all-shared --scope \"ops:read catalog:read\" --out ./digest",
		},
		spec: argv.Spec{Flags: append([]argv.Flag{
			{Name: "name", Kind: argv.String, Required: true, Help: "the agent's name in the workspace"},
			{Name: "out", Kind: argv.String, Required: true, Help: "directory for the agent's key and tokens (used as KELSO_CONFIG_DIR)"},
			{Name: "ops", Kind: argv.String, Help: "comma-separated op ids the agent may call (default: all)"},
			{Name: "ttl", Kind: argv.String, Help: "end the login after this time, used or not: a Go duration, 1m to 720h"},
			{Name: "until-ended", Kind: argv.Bool, Help: "keep the login until somebody ends it, also if the agent doesn't work for a long time"},
			{Name: "scope", Kind: argv.String, Help: `space-separated scopes (default "` + agentScope + `")`},
			{Name: "resource", Kind: argv.String, Values: []string{"both", "api", "mcp"}, Help: `families to issue: /v1 for kelso call, /mcp for kelso mcp (default "both")`},
			noBrowser,
		}, givenFlags...)},
		run: runWorkspaceAgentAdd,
	})
	register(&command{
		name:    "team agent connections",
		summary: "Replace what an agent of the workspace may use (step-up for anything more than now); it holds from its next use on",
		examples: []string{"kelso team agent connections nightly --connections github,jira --read-only jira",
			"kelso team agent connections agt_… --connections all-shared"},
		spec: argv.Spec{Args: agentArg, Flags: append([]argv.Flag{noBrowser}, givenFlags...)},
		run:  runWorkspaceAgentConnections,
	})
	register(&command{
		name:     "team agent key",
		summary:  "Take the key of an agent of the workspace away and show a code for a new one (step-up). It also brings back one whose access has ended",
		examples: []string{"kelso team agent key nightly", "kelso team agent key agt_… --no-browser"},
		spec:     argv.Spec{Args: agentArg, Flags: []argv.Flag{noBrowser}},
		run:      runWorkspaceAgentKey,
	})
	register(&command{
		name:     "team agent end",
		summary:  "End an agent of the workspace for good, with its logins and helpers",
		examples: []string{"kelso team agent end nightly", "kelso team agent end agt_…"},
		spec:     argv.Spec{Args: agentArg},
		run:      runWorkspaceAgentEnd,
	})
}

func workspaceAgents(ctx context.Context, s *session) ([]api.WorkspaceAgent, error) {
	r, err := s.admin().ListWorkspaceAgentsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200.Items, nil
}

// workspaceAgent opens the session and finds the agent the command names, by its name or id.
func (inv *invocation) workspaceAgent(ctx context.Context) (*session, string, error) {
	s, err := inv.open()
	if err != nil {
		return nil, "", err
	}
	id, err := idByName(ctx, inv.str("agent"), named[api.WorkspaceAgent]{what: "agent of the workspace", prefix: "agt_", list: "kelso team agent list",
		page: func(ctx context.Context, _ *string) ([]api.WorkspaceAgent, *string, bool, error) {
			list, err := workspaceAgents(ctx, s)
			return list, nil, true, err
		},
		ref: func(a api.WorkspaceAgent) (string, string) { return a.Id, a.Name }})
	return s, id, err
}

// given are --connections and --read-only. Nothing is never everything: the person has to say so.
func (inv *invocation) given() (api.WorkspaceAgentChoice, error) {
	var c api.WorkspaceAgentChoice
	conns, readOnly := splitList(inv.str("connections")), inv.list("read_only")
	switch {
	case len(conns) == 0:
		return c, clierr.Usage("--connections is missing: it names the shared connections that the agent may use, or `all-shared`")
	case len(conns) == 1 && conns[0] == "all-shared":
		if len(readOnly) > 0 {
			return c, clierr.Usage("--read-only is for connections named in --connections; for an agent that only reads give it --scope \"ops:read catalog:read\"")
		}
		every := true
		c.EveryShared = &every
		return c, nil
	}
	c.Connections = &conns
	if len(readOnly) > 0 {
		may := api.ConnectionRights{}
		for _, r := range readOnly {
			may[r] = []api.ActionCategory{"read"}
		}
		c.May = &may
	}
	return c, nil
}

// byID has each named connection by its id: a name may lead to another one by the time the confirmation is given.
func byID(ctx context.Context, s *session, c api.WorkspaceAgentChoice) (api.WorkspaceAgentChoice, error) {
	if c.Connections == nil {
		return c, nil
	}
	idOf := map[string]string{}
	for _, name := range *c.Connections {
		if connectionIDOK(name) {
			idOf[name] = name
			continue
		}
		r, err := s.api().GetConnectionWithResponse(ctx, name)
		if err := check(r, err, http.StatusOK); err != nil {
			return c, err
		}
		idOf[name] = r.JSON200.Id
	}
	out := api.WorkspaceAgentChoice{Connections: &[]string{}}
	for _, name := range *c.Connections {
		*out.Connections = append(*out.Connections, idOf[name])
	}
	if c.May != nil {
		may := api.ConnectionRights{}
		for name, rights := range *c.May {
			id, ok := idOf[name]
			if !ok {
				return c, clierr.Usage("--read-only names " + name + ", which isn't in --connections")
			}
			may[id] = rights
		}
		out.May = &may
	}
	return out, nil
}

func runWorkspaceAgentList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	list, err := workspaceAgents(ctx, s)
	if err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(list, nil)
	}
	rows := make([]map[string]any, 0, len(list))
	for _, a := range list {
		rows = append(rows, map[string]any{"id": a.Id, "name": a.Name, "connections": givenLine(a), "last_used_at": a.LastUsedAt,
			"state": agentState(a), "responsible": responsibleLine(a)})
	}
	return inv.print(rows, workspaceAgentColumns)
}

// responsibleLine names the person to ask about an agent, and says when that person is no longer here.
func responsibleLine(a api.WorkspaceAgent) string {
	who := cmp.Or(deref(a.ResponsibleName), deref(a.Responsible), "nobody")
	if a.ResponsibleInactive != nil {
		who += " (not active here any more)"
	}
	return who
}

func givenLine(a api.WorkspaceAgent) string {
	if a.EveryShared {
		return "every shared one"
	}
	var out []string
	for _, c := range a.Connections {
		l := c.Label
		if c.May != nil && len(*c.May) == 1 {
			l += " (read only)"
		} else if c.May != nil {
			l += " (limited)"
		}
		if !c.Usable {
			l += " (not usable now)"
		}
		out = append(out, l)
	}
	if out == nil {
		return "none"
	}
	return strings.Join(out, ", ")
}

func agentState(a api.WorkspaceAgent) string {
	switch {
	case a.AwaitsKey != nil && *a.AwaitsKey:
		return "waits for a new key"
	case a.Access == nil:
		return "its access has ended; a new key brings it back"
	case a.Stopped != nil && *a.Stopped:
		return "stopped; a new key brings it back"
	}
	return "works"
}

func runWorkspaceAgentAdd(ctx context.Context, inv *invocation) error {
	c, err := inv.given()
	if err != nil {
		return err
	}
	if inv.str("ttl") != "" && inv.flag("until_ended") {
		return clierr.Usage("--ttl and --until-ended exclude each other")
	}
	n, unlock, err := inv.agentDirectory(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if c, err = byID(ctx, n.s, c); err != nil {
		return err
	}
	body := api.WorkspaceAgentCreate{Name: inv.str("name"), Jkt: n.key.Thumbprint(), Connections: c.Connections, EveryShared: c.EveryShared, May: c.May}
	if v := splitList(inv.str("ops")); len(v) > 0 {
		body.Ops = &v
	}
	if v := strings.Fields(inv.str("scope")); len(v) > 0 {
		body.Scopes = &v
	}
	if v := inv.str("resource"); v == "api" || v == "mcp" {
		body.Resources = &[]api.WorkspaceAgentCreateResources{api.WorkspaceAgentCreateResources(v)}
	}
	if v := inv.str("ttl"); v != "" {
		body.Ttl = &v
	}
	if kept := inv.flag("until_ended"); kept {
		body.UntilEnded = &kept
	}
	// Before the confirmation, so that a directory that can't be written doesn't cost one.
	if err := n.save(); err != nil {
		return err
	}
	inv.noteRoleRules(ctx, n.s, c)
	hdr, err := inv.stepUp(ctx, n.s, http.MethodPost, "/v1/admin/agents", nil, body, "Make the agent "+body.Name+", which belongs to the workspace")
	if err != nil {
		return err
	}
	r, err := n.s.admin().CreateWorkspaceAgentWithResponse(ctx, &api.CreateWorkspaceAgentParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	l := r.JSON201
	if err := n.saveTokens(ctx, tokensOf(l)); err != nil {
		inv.note("Agent %s was made but its login could not be stored; end it with `kelso team agent end %s`.", l.Agent.Id, l.Agent.Id)
		return err
	}
	dir := output.Clean(n.out.Dir)
	inv.note("Agent %s (%s) belongs to the workspace and can sign in from %s.", l.Agent.Id, output.Clean(l.Agent.Name), dir)
	inv.note("%s", ownLoginEnds(l))
	if !l.UntilEnded {
		inv.note("When its access has ended, `kelso team agent key %s` brings it back.", l.Agent.Id)
	}
	inv.noteUnusable(ctx, n.s, l.Agent.Id)
	inv.note("It goes on when people leave. Run it with KELSO_CONFIG_DIR=%s, e.g. `kelso mcp` or `kelso call …`; end it with `kelso team agent end %s`.", dir, l.Agent.Id)
	inv.agentMCPClients(n.out.Dir, agentResources(inv))
	return inv.print(map[string]any{"agent": l.Agent, "config_dir": n.out.Dir, "scope": strings.Join(l.Scopes, " "), "until_ended": l.UntilEnded,
		"every_shared": c.EveryShared != nil, "connections": c.Connections}, nil)
}

// noteUnusable names the connections that a new agent can't use yet, because of a member list or because they are off. The agent is made
// by then, so a failure only says that it isn't known.
func (inv *invocation) noteUnusable(ctx context.Context, s *session, id string) {
	list, err := workspaceAgents(ctx, s)
	if err != nil {
		inv.note("Whether it can use all of its connections could not be read: %v", err)
		return
	}
	for _, a := range list {
		if a.Id == id {
			inv.noteUnusableOf(a)
		}
	}
}

func (inv *invocation) noteUnusableOf(a api.WorkspaceAgent) {
	for _, c := range a.Connections {
		if !c.Usable {
			inv.note("It can't use %s yet: the connection is off, or its list of who may use it doesn't name the agent.", output.Clean(c.Label))
		}
	}
	if a.LeftOut != nil {
		for _, c := range *a.LeftOut {
			inv.note("It can't use %s yet: its list of who may use it doesn't name the agent.", output.Clean(c.Label))
		}
	}
}

// noteRoleRules names the rules about roles that will hold for an agent of the workspace with these connections. They were written for
// people, and whoever makes the agent should know it before the confirmation. It never stops the command.
func (inv *invocation) noteRoleRules(ctx context.Context, s *session, c api.WorkspaceAgentChoice) {
	q := api.AgentRulesQuery{Connections: c.Connections, EveryShared: c.EveryShared}
	r, err := s.admin().PreviewAgentRulesWithResponse(ctx, q)
	if err := check(r, err, http.StatusOK); err != nil {
		inv.note("Which rules about roles will hold for it could not be read: %v", err)
		return
	}
	if len(r.JSON200.Rules) == 0 {
		return
	}
	var hold, closed []api.AgentRule
	for _, x := range r.JSON200.Rules {
		if !x.Data && x.Outcome == "allow" {
			closed = append(closed, x)
		} else {
			hold = append(hold, x)
		}
	}
	inv.noteRules("It has no role, so these rules about roles hold for it. `of: person` in a rule leaves it out:", hold)
	inv.noteRules("These rules allow by role, so they open nothing for it:", closed)
}

func (inv *invocation) noteRules(head string, rules []api.AgentRule) {
	if len(rules) == 0 {
		return
	}
	inv.note("%s", head)
	for _, x := range rules {
		kind := "rule"
		if x.Data {
			kind = "data rule"
		}
		inv.note("  %s %s: %s on %s", kind, output.Clean(x.Rule), output.Clean(x.Outcome), output.Clean(strings.Join(x.Connections, ", ")))
	}
}

func runWorkspaceAgentConnections(ctx context.Context, inv *invocation) error {
	c, err := inv.given()
	if err != nil {
		return err
	}
	s, id, err := inv.workspaceAgent(ctx)
	if err != nil {
		return err
	}
	if c, err = byID(ctx, s, c); err != nil {
		return err
	}
	inv.noteRoleRules(ctx, s, c)
	var now api.WorkspaceAgent
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/admin/agents/{agent}/connections", map[string]string{"agent": id}, c, "",
		"Give agent "+id+" more connections or rights", func(hdr *string) error {
			r, err := s.admin().SetWorkspaceAgentConnectionsWithResponse(ctx, id, &api.SetWorkspaceAgentConnectionsParams{KelsoStepUp: hdr}, c)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			now = *r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	inv.note("It may now use: %s.", output.Clean(givenLine(now)))
	inv.noteUnusableOf(now)
	return inv.print(now, nil)
}

func runWorkspaceAgentKey(ctx context.Context, inv *invocation) error {
	s, id, err := inv.workspaceAgent(ctx)
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/agents/{agent}/reset", map[string]string{"agent": id}, nil, "Give agent "+id+" a new key")
	if err != nil {
		return err
	}
	r, err := s.admin().ResetWorkspaceAgentKeyWithResponse(ctx, id, &api.ResetWorkspaceAgentKeyParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	inv.note("Its old key and logins no longer work. Within 10 minutes, run `kelso agent key %s --out <its directory>` on its machine and enter the code. A directory that is new also needs --gateway and --gateway-identity.", id)
	inv.note("Its watches wait until an owner or admin lets them go on in the web admin (Watches).")
	return inv.print(r.JSON201, nil)
}

func runWorkspaceAgentEnd(ctx context.Context, inv *invocation) error {
	s, id, err := inv.workspaceAgent(ctx)
	if err != nil {
		return err
	}
	r, err := s.admin().EndWorkspaceAgentWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Ended %s, with its logins and helpers.", id)
	return inv.print(map[string]any{"ended": id}, nil)
}
