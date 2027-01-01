package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Vendor MCP tools (2r; design 31 Custom MCP servers): `kelso mcp tools` lists the tools of the remote MCP server a
// connector names, with kelso's pin state and class; `kelso mcp call` calls one; `kelso mcp pin` pins tools in the
// permission settings, which makes their calls actions with the class a pattern gives them. An unpinned tool is an
// unknown write, which the unknown-requests setting decides.

var mcpToolColumns = []output.Column{
	{Header: "TOOL", Path: "name"}, {Header: "PIN", Path: "pin"}, {Header: "CLASS", Path: "class"},
	{Header: "KNOWN", Path: "known"}, {Header: "SERVER SAYS", Path: "hints"}, {Header: "TITLE", Path: "title"},
}

func init() {
	register(&command{
		name:    "mcp tools",
		summary: "List the tools of a connection's vendor MCP server: pin state, class, and what the server says of them",
		examples: []string{
			"kelso mcp tools github",
			"kelso mcp tools github@work --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			conn, err := inv.rawAccount(ctx)
			if err != nil {
				return err
			}
			s, err := inv.open()
			if err != nil {
				return err
			}
			list, err := mcpTools(ctx, s, conn)
			if err != nil {
				return err
			}
			if inv.mode == output.JSON {
				return inv.print(list, nil)
			}
			inv.noteServers(list)
			return inv.print(mcpToolRows(list.Tools), mcpToolColumns)
		},
	})
	register(&command{
		name:    "mcp call",
		summary: "Call a tool of a connection's vendor MCP server (ops:read for a known read tool, else ops:write)",
		examples: []string{
			`kelso mcp call github get_issue --arg owner=acme --arg repo=api --arg issue_number=7`,
			`kelso mcp call github create_issue --arguments '{"owner":"acme","repo":"api","title":"Flaky"}' --wait`,
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "tool", Required: true}},
			Flags: append([]argv.Flag{
				{Name: "arguments", Kind: argv.String, Help: "the arguments as a JSON object, or @file"},
				{Name: "arg", Kind: argv.Each, Help: "an argument name=value; the value is JSON when it parses, else a string (repeatable)"},
			}, rawFlags...)},
		run: runMCPCall,
	})
	register(&command{
		name: "mcp pin",
		summary: "Pin a connection's vendor MCP tools on the definitions the server lists now (a loosening: passkey " +
			"step-up); a pinned tool whose definition changes is refused until it is pinned again",
		examples: []string{
			"kelso mcp pin github --all",
			"kelso mcp pin github get_issue list_issues",
			"kelso mcp pin github --changed --dry-run",
			"kelso mcp pin github --unpin rotate_deploy_keys",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "tool", Variadic: true}},
			Flags: []argv.Flag{
				{Name: "all", Kind: argv.Bool, Help: "pin every tool the server lists"},
				{Name: "changed", Kind: argv.Bool, Help: "pin again every pinned tool whose definition changed"},
				{Name: "unpin", Kind: argv.Bool, Help: "remove the named tools' pins instead"},
				{Name: "dry-run", Kind: argv.Bool, Help: "show what the change would do; change nothing"},
				{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
			}},
		run: runMCPPin,
	})
}

func mcpTools(ctx context.Context, s *session, conn string) (*api.MCPToolList, error) {
	r, err := s.api().ListMCPToolsWithResponse(ctx, conn)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200, nil
}

// unlisted says in words why the limits of the whole list left a server out.
var unlisted = map[api.MCPServerListedReason]string{
	api.ServerTimeout:  "it didn't answer in the time the whole list has",
	api.ServerTooLarge: "its tools don't fit in the list beside those of the other servers",
}

// noteServers says which servers of a connector with several didn't answer, so that nobody takes the list for whole, and whose
// tools are closed, pinned or not.
func (inv *invocation) noteServers(list *api.MCPToolList) {
	for _, s := range list.Servers {
		if s.Closed != nil && *s.Closed {
			inv.note("The tools of %s are closed: this connection holds back sign-in codes, links and keys, and kelso can't recognise "+
				"them as well in what these tools return. kelso's own operations for the service go on. The tools open when the "+
				"connection's permissions let such text through (sensitive: mark).", output.Clean(cmp.Or(deref(s.Id), "the server")))
		}
		if s.Error != nil {
			why := *s.Error
			if s.Reason != nil {
				if w, ok := unlisted[*s.Reason]; ok {
					why = w
				}
			}
			inv.note("The tools of %s (%s) are missing: %s.", output.Clean(cmp.Or(deref(s.Id), "the server")), output.Clean(s.Url), output.Clean(why))
		}
	}
}

// mcpToolRows is the tool list as a table: the server's annotations are shown as what it says, not as the class.
func mcpToolRows(tools []api.MCPTool) []map[string]any {
	rows := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		class := string(t.Class.Kind)
		if t.Class.Pattern != nil {
			class += " (" + *t.Class.Pattern + ")"
		} else {
			class = "unknown " + class
		}
		var hints []string
		if a, ok := t.Definition["annotations"].(map[string]any); ok {
			for _, h := range []string{"readOnlyHint", "destructiveHint", "openWorldHint"} {
				if v, ok := a[h].(bool); ok && v {
					hints = append(hints, strings.TrimSuffix(h, "Hint"))
				}
			}
		}
		title, _ := t.Definition["title"].(string)
		rows = append(rows, map[string]any{"name": t.Name, "pin": string(t.Pin), "class": class, "known": t.Known,
			"hints": strings.Join(hints, ", "), "title": title})
	}
	return rows
}

func runMCPCall(ctx context.Context, inv *invocation) error {
	conn, err := inv.rawAccount(ctx)
	if err != nil {
		return err
	}
	args := map[string]any{}
	if v := inv.str("arguments"); v != "" {
		raw, err := inv.bodyArg(v)
		if err != nil {
			return err
		}
		if err := decodeExact(raw, &args); err != nil || args == nil {
			return clierr.Usage("--arguments is not a JSON object")
		}
	}
	if err := namedValues(args, inv.list("arg"), "arguments"); err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	body, err := json.Marshal(api.MCPToolCall{Tool: inv.str("tool"), Arguments: &args})
	if err != nil {
		return clierr.Usage("the arguments are not valid JSON")
	}
	params := &api.CallMCPToolParams{}
	if dry := inv.flag("_dry_run"); dry {
		params.KelsoDryRun = &dry
	}
	r, err := s.api().CallMCPToolWithBodyWithResponse(ctx, conn, params, "application/json", bytes.NewReader(body))
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if r.JSON202 != nil {
		return inv.held(ctx, r.JSON202)
	}
	return inv.printCallResult(ctx, r.JSON200)
}

func runMCPPin(ctx context.Context, inv *invocation) error {
	names := inv.strs("tool")
	all, changed, unpin := inv.flag("all"), inv.flag("changed"), inv.flag("unpin")
	switch {
	case unpin && (all || changed):
		return clierr.Usage("--unpin removes the named tools' pins: name them, without --all or --changed")
	case len(names) == 0 && !all && !changed:
		return clierr.Usage("say which tools: name them, or --all, or --changed")
	case len(names) > 0 && (all || changed):
		return clierr.Usage("name tools or give --all or --changed, not both")
	}
	conn, err := inv.rawAccount(ctx)
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	return inv.pinMCPTools(ctx, s, conn, nil, names, all, changed, unpin)
}

// pinMCPTools pins (or unpins) a connection's tools in the permission settings: the named ones, every listed one
// (all) or every pinned one whose definition changed (changed), each on the definition of list, the listing the
// owner was shown (nil: the server's tools now).
func (inv *invocation) pinMCPTools(ctx context.Context, s *session, conn string, list *api.MCPToolList, names []string,
	all, changed, unpin bool) error {
	cr, err := s.api().GetConnectionWithResponse(ctx, conn)
	if err := check(cr, err, http.StatusOK); err != nil {
		return err
	}
	id, label := cr.JSON200.Id, cr.JSON200.Label // the settings name the connection by its id
	if list == nil {
		if list, err = mcpTools(ctx, s, conn); err != nil {
			return err
		}
		if all || changed {
			inv.noteServers(list)
		}
	}
	byName := map[string]api.MCPTool{}
	for _, t := range list.Tools {
		byName[t.Name] = t
	}
	for _, n := range names {
		if _, ok := byName[n]; !ok && !unpin {
			return clierr.New("not_found", clierr.ExitNotFound, "the server lists no tool "+output.Clean(n), "`kelso mcp tools` lists them")
		}
	}
	pins := map[string]string{}
	for _, t := range list.Tools {
		switch {
		case all, changed && t.Pin == api.MCPToolPinChanged, slices.Contains(names, t.Name):
			pins[t.Name] = t.DefinitionHash
		}
	}
	if !unpin && len(pins) == 0 {
		inv.note("Nothing to pin.")
		return nil
	}
	what := fmt.Sprintf("Pin %d tools of %s", len(pins), label)
	if unpin {
		what = fmt.Sprintf("Unpin %d tools of %s", len(names), label)
	}
	v, err := inv.savePermissions(ctx, s, func(st *api.PermissionSettings) error {
		if st.Services == nil {
			st.Services = &map[string]api.ServicePermissionSettings{}
		}
		svc := (*st.Services)[id]
		if svc.Tools == nil {
			svc.Tools = &map[string]string{}
		}
		for n, h := range pins {
			(*svc.Tools)[n] = h
		}
		if unpin {
			for _, n := range names {
				delete(*svc.Tools, n)
			}
		}
		if len(*svc.Tools) == 0 {
			svc.Tools = nil
		}
		(*st.Services)[id] = svc
		return nil
	}, what)
	if err != nil || v == nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(v, nil)
	}
	inv.note("%s.", what)
	return nil
}

// offerMCPPins follows a stored credential: when the connector has a vendor MCP server, it shows the tools and pins
// all of them in the same confirmation (--pin-tools, or yes on a terminal). A connector without one says nothing.
func (inv *invocation) offerMCPPins(ctx context.Context, s *session, conn string) error {
	r, err := s.api().ListMCPToolsWithResponse(ctx, conn)
	if err != nil || r.JSON200 == nil {
		return nil //nolint:nilerr // no MCP server, or the tools can't be listed yet: `kelso mcp pin` later
	}
	list := r.JSON200
	inv.noteServers(list)
	if len(list.Tools) == 0 {
		return nil
	}
	var urls []string
	for _, s := range list.Servers {
		if s.Error == nil {
			urls = append(urls, output.Clean(s.Url))
		}
	}
	inv.note("The service's own MCP (%s) lists %d tools. Unpinned tools are unknown writes that the "+
		"unknown-requests setting decides; pinned ones get the class their pattern gives.", strings.Join(urls, ", "), len(list.Tools))
	if err := inv.print(mcpToolRows(list.Tools), mcpToolColumns); err != nil {
		return err
	}
	if !inv.flag("pin_tools") {
		if !inv.interactive() {
			inv.note("Pin them later with `kelso mcp pin %s --all`.", conn)
			return nil
		}
		inv.note("Pin all %d tools on these definitions? [y/N]", len(list.Tools))
		line, err := readLineContext(ctx, inv.env.Stdin)
		if err != nil || !strings.EqualFold(strings.TrimSpace(line), "y") {
			inv.note("Not pinned. Pin them later with `kelso mcp pin %s --all`.", conn)
			return nil
		}
	}
	// The definitions confirmed are the ones shown: listing again could pin a tool the server changed meanwhile.
	return inv.pinMCPTools(ctx, s, conn, list, nil, true, false, false)
}
