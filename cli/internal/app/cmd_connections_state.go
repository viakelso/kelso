package app

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/sdk/go/api"
)

// Narrowing a connection from the CLI (06 Who can change it, 22 Screens: Connections): disabling it and lowering its
// broker ceiling are narrowing, so they need no step-up and are sent to the broker; removing it needs one.
// Re-enabling, widening the ceiling and deleting the broker record and its secret are local to the broker host:
// the gateway answers the command to run there, and these print it.

func init() {
	register(&command{
		name:    "connections disable",
		summary: "Disable a connection: the gateway stops routing to it at once and tells the broker; re-enabling is local",
		examples: []string{
			"kelso connections disable github-org",
			"kelso connections disable con_… --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}},
		run:  runConnectionDisable,
	})
	register(&command{
		name: "connections ceiling",
		summary: "Lower a connection's broker ceiling (access, ops, raw, MCP, rate); a widening is refused: it is " +
			"local to the broker host",
		examples: []string{
			"kelso connections ceiling github-org --access read --raw deny",
			"kelso connections ceiling github-org --op github.issue.list --op github.pull.list --rps 2",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "access", Kind: argv.String, Values: []string{"read", "read_write"}, Help: "what the credential may do"},
			{Name: "op", Kind: argv.Each, Help: "an op the ceiling keeps; repeat for each. The ops given replace the ceiling's ops"},
			{Name: "raw", Kind: argv.String, Values: []string{"deny", "read", "allow"}, Help: "raw REST and GraphQL requests"},
			{Name: "mcp", Kind: argv.String, Values: []string{"deny", "read", "allow"}, Help: "the vendor MCP server's tools"},
			{Name: "rps", Kind: argv.Int, Help: "requests per second"},
			{Name: "burst", Kind: argv.Int, Help: "requests in a burst"},
			{Name: "concurrency", Kind: argv.Int, Help: "requests at once"},
		}},
		run: runConnectionCeiling,
	})
	register(&command{
		name: "connections remove",
		summary: "Remove a connection (passkey step-up): it is disabled at the broker first; deleting the broker " +
			"record and its secret is local",
		examples: []string{
			"kelso connections remove github-org",
			"kelso connections remove con_… --no-browser --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runConnectionRemove,
	})
}

func runConnectionDisable(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	r, err := s.admin().DisableConnectionWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if err := inv.print(r.JSON200, connectionColumns); err != nil {
		return err
	}
	if c := r.JSON200.LocalEnableCommand; c != nil && *c != "" {
		inv.note("Disabled. Re-enabling is local; on the broker host run: %s", *c)
	}
	return nil
}

func runConnectionRemove(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	conn := inv.str("connection")
	id, err := inv.connectionID(ctx, s, conn)
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/remove",
		map[string]string{"connection": id}, nil, fmt.Sprintf("Remove connection %s (%s)", conn, id))
	if err != nil {
		return err
	}
	r, err := s.admin().RemoveConnectionWithResponse(ctx, id, &api.RemoveConnectionParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if err := inv.print(r.JSON200, connectionColumns); err != nil {
		return err
	}
	if c := r.JSON200.LocalDeleteCommand; c != nil && *c != "" {
		inv.note("Removed. The broker keeps the record and its secret until its host runs: %s", *c)
	}
	return nil
}

// runConnectionCeiling reads the ceiling the broker stored, lowers what the flags name, and sends it with the
// connection's ETag, so a ceiling changed in between is refused rather than overwritten.
func runConnectionCeiling(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	cur, err := s.api().GetConnectionWithResponse(ctx, inv.str("connection"))
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	c := cur.JSON200
	if c.StoredCeiling == nil {
		return clierr.New("conflict", clierr.ExitOther, "the gateway doesn't know the ceiling the broker stored for this connection",
			"check the connection with kelso connections show, then try again")
	}
	next, err := inv.lowerCeiling(*c.StoredCeiling)
	if err != nil {
		return err
	}
	params := &api.NarrowConnectionCeilingParams{}
	if etag := cur.HTTPResponse.Header.Get("ETag"); etag != "" {
		params.IfMatch = &etag
	}
	r, err := s.admin().NarrowConnectionCeilingWithResponse(ctx, c.Id, params, next)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, connectionColumns)
}

// lowerCeiling is stored with the flags applied; a usage error when no flag is given, or an op is outside it. A
// value above stored is sent as given: the gateway refuses the widening and names the local command.
func (inv *invocation) lowerCeiling(stored api.Ceiling) (api.Ceiling, error) {
	next := stored
	next.Ops = slices.Clone(stored.Ops)
	changed := false
	if v := inv.str("access"); v != "" {
		next.Access, changed = api.CeilingAccess(v), true
	}
	if v := inv.str("raw"); v != "" {
		next.Raw, changed = api.CeilingRaw(v), true
	}
	if v := inv.str("mcp"); v != "" {
		next.Mcp, changed = api.CeilingMcp(v), true
	}
	if ops, _ := inv.res.Values["op"].([]string); len(ops) > 0 {
		var outside []string
		for _, o := range ops {
			if !slices.Contains(stored.Ops, o) {
				outside = append(outside, o)
			}
		}
		if len(outside) > 0 {
			return next, clierr.Usage("not in the connection's ceiling: " + strings.Join(outside, ", ") +
				" (adding an op widens it, which is local to the broker host)")
		}
		next.Ops, changed = slices.Compact(slices.Sorted(slices.Values(ops))), true
	}
	for name, dst := range map[string]*int{"rps": &next.Rate.Rps, "burst": &next.Rate.Burst, "concurrency": &next.Rate.Concurrency} {
		if n, ok := inv.res.Values[name].(int64); ok && inv.res.Set[name] {
			if n < 0 {
				return next, clierr.Usage("--" + name + " can't be negative")
			}
			*dst, changed = int(n), true
		}
	}
	if !changed {
		return next, clierr.Usage("nothing to change: give --access, --op, --raw, --mcp, --rps, --burst or --concurrency")
	}
	return next, nil
}
