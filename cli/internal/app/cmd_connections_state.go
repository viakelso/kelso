package app

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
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
		name: "connections disable",
		summary: "Disable a connection, the way to stop a credential you suspect: the gateway stops routing to it and tells " +
			"the broker, both at once; re-enabling is local",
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
		summary: "Remove a connection (passkey step-up): agents lose it at once, kelso deletes the drafts it made with it, and " +
			"then the broker disables it; to stop a suspected credential at the broker at once, disable it first; deleting " +
			"the broker record and its secret is local",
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
	switch c := r.JSON200.LocalEnableCommand; {
	case r.JSON200.Status == api.ConnectionStatusRemoved: // removed before; this only told its broker
	case deletedAtBroker(r.JSON200):
		inv.note("Disabled. Its broker has no such connection any more: it was deleted on the broker's host, so it can't be enabled again.")
	case c != nil && *c != "":
		inv.note("Disabled. Re-enabling is local; on the broker host run: %s", *c)
	}
	if untold(r.JSON200) {
		inv.note("warning: the broker hasn't disabled it yet: kelso goes on telling it, as soon as it is connected. " +
			"A revoked broker is never told: delete the connection on its host.")
	}
	if d := r.JSON200.Drafts; d != nil && d.Waiting > 0 && (r.JSON200.Status == api.ConnectionStatusRemoved || deletedAtBroker(r.JSON200)) {
		inv.note("%s kelso made with it %s at the service, which kelso can't delete any more%s. Delete them there.",
			draftCount(d.Waiting), waits(d.Waiting), firstPosts(d))
	} else if d != nil && d.Waiting > 0 {
		inv.note("%s kelso made with it %s at the service, which kelso no longer holds back%s. Enable the connection "+
			"again before that, or delete them there.", draftCount(d.Waiting), waits(d.Waiting), firstPosts(d))
	}
	return nil
}

// untold reports whether the connection's broker, by the gateway's answer, has yet to disable it.
func untold(c *api.Connection) bool { return c.DisabledAtBroker != nil && !*c.DisabledAtBroker }

// deletedAtBroker reports whether the connection's broker said that it has no such connection any more.
func deletedAtBroker(c *api.Connection) bool { return c.DeletedAtBroker != nil && *c.DeletedAtBroker }

// noteDrafts says what became of the drafts kelso made with a connection that ended: a draft that is left posts by
// itself, so each is named with its time.
func (inv *invocation) noteDrafts(d *api.ConnectionDrafts) {
	if d == nil {
		return
	}
	if d.Deleted != nil && *d.Deleted > 0 {
		inv.note("Deleted at the service: %s kelso made with it.", draftCount(*d.Deleted))
	}
	if d.Waiting == 0 {
		return
	}
	inv.note("warning: not deleted at the service: %s%s", draftCount(d.Waiting), firstPosts(d))
	listed := 0
	if d.Left != nil {
		listed = len(*d.Left)
		for _, l := range *d.Left {
			id, at, then := "(id unknown)", "at an unknown time", "delete it at the service"
			if l.Id != nil {
				id = *l.Id
			}
			if l.Channel != nil {
				id += " in " + *l.Channel
			}
			if l.PostsAt != nil {
				at = "at " + l.PostsAt.UTC().Format(time.RFC3339)
			}
			if l.Retrying {
				switch problem.Code(l.Code) {
				case problem.WorkspaceDeleting:
					then = "kelso deletes it once the workspace's deletion is final, or after a restore"
				case problem.WorkspaceSuspended, problem.AppStopped:
					then = "kelso deletes it once the workspace may be used again"
				default:
					then = "kelso goes on trying to delete it"
				}
			}
			inv.note("  draft %s posts %s (%s): %s", id, at, l.Code, then)
		}
	}
	if d.Waiting > listed {
		inv.note("  and %d more", d.Waiting-listed)
	}
}

func draftCount(n int) string {
	if n == 1 {
		return "1 draft"
	}
	return fmt.Sprintf("%d drafts", n)
}

func waits(n int) string {
	if n == 1 {
		return "waits"
	}
	return "wait"
}

func firstPosts(d *api.ConnectionDrafts) string {
	if d.FirstPostsAt == nil {
		return ""
	}
	at := d.FirstPostsAt.UTC().Format(time.RFC3339)
	if d.Waiting == 1 {
		return ": it posts by itself at " + at
	}
	return ": the first posts by itself at " + at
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
	if untold(r.JSON200) {
		inv.note("Removed: nothing can use it through kelso any more. warning: its broker hasn't disabled it yet; kelso tells it "+
			"once the drafts it made with the connection are deleted and the broker is connected. A revoked broker "+
			"is never told: delete the connection on its host. If you suspect the credential, "+
			"don't wait for that: kelso connections disable %s", id)
	}
	if deletedAtBroker(r.JSON200) {
		inv.note("Removed. Its broker has no such connection any more: it was deleted on the broker's host, with its secret.")
	} else if c := r.JSON200.LocalDeleteCommand; c != nil && *c != "" {
		inv.note("Removed. The broker keeps the record and its secret until its host runs: %s", *c)
	}
	inv.noteDrafts(r.JSON200.Drafts)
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
