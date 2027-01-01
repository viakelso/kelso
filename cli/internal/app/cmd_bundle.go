package app

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Access bundles (05 Access bundles): a person's saved selections of connections. `kelso agent token --bundle` copies one
// into the agent's login; a later change of the bundle reaches no agent.

var bundleColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "CONNECTIONS", Path: "connections"}, {Header: "AGENTS", Path: "agents"},
}

var bundleEntryColumns = []output.Column{
	{Header: "CONNECTION", Path: "connection"}, {Header: "LABEL", Path: "label"}, {Header: "STATE", Path: "state"},
}

const bundleKept = "Agents authorized from it earlier keep what they have; to take a connection from all agents at once, disable it."

func init() {
	arg := []argv.Arg{{Name: "bundle", Required: true}}
	register(&command{
		name:     "bundle list",
		summary:  "List your access bundles, saved selections of connections for `kelso agent token --bundle`",
		examples: []string{"kelso bundle list", "kelso bundle list --json"},
		run:      runBundleList,
	})
	register(&command{
		name:     "bundle show",
		summary:  "Show an access bundle's connections and the agents authorized from it",
		examples: []string{"kelso bundle show work", "kelso bundle show bdl_… --json"},
		spec:     argv.Spec{Args: arg},
		run: func(ctx context.Context, inv *invocation) error {
			_, b, err := inv.bundleArg(ctx)
			if err != nil {
				return err
			}
			return inv.printBundle(b)
		},
	})
	register(&command{
		name:    "bundle create",
		summary: "Save a selection of connections under a name; it gives no access by itself",
		examples: []string{"kelso bundle create work --connections github,slack,linear",
			`kelso bundle create private --connections gmail --description "at home"`},
		spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
			{Name: "connections", Kind: argv.String, Required: true, Help: "comma-separated labels or ids of connections you can use"},
			{Name: "description", Kind: argv.String, Help: "a note for yourself"},
		}},
		run: runBundleCreate,
	})
	register(&command{
		name:     "bundle edit",
		summary:  "Change an access bundle's connections, name or description; agents authorized earlier keep what they have",
		examples: []string{"kelso bundle edit work --add gmail --remove slack", "kelso bundle edit work --name office"},
		spec: argv.Spec{Args: arg, Flags: []argv.Flag{
			{Name: "add", Kind: argv.String, Help: "comma-separated labels or ids of connections to add"},
			{Name: "remove", Kind: argv.String, Help: "comma-separated labels or ids of connections to take out"},
			{Name: "name", Kind: argv.String, Help: "its new name"},
			{Name: "description", Kind: argv.String, Help: `its new description; "" removes it`},
		}},
		run: runBundleEdit,
	})
	register(&command{
		name:     "bundle delete",
		summary:  "Delete an access bundle; agents authorized from it keep what they have",
		examples: []string{"kelso bundle delete work", "kelso bundle delete bdl_…"},
		spec:     argv.Spec{Args: arg},
		run: func(ctx context.Context, inv *invocation) error {
			s, b, err := inv.bundleArg(ctx)
			if err != nil {
				return err
			}
			r, err := s.api().DeleteAccessBundleWithResponse(ctx, b.Id)
			if err := check(r, err, http.StatusNoContent); err != nil {
				return err
			}
			inv.note("Deleted %s (%s). Agents authorized from it keep what they have.", output.Clean(b.Name), b.Id)
			return nil
		},
	})
}

func listBundles(ctx context.Context, s *session) ([]api.AccessBundle, error) {
	r, err := s.api().ListAccessBundlesWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200.Items, nil
}

// findBundle is the bundle of all with this id, or else with this name, which is one person's only once. The id goes first: a name
// may be anything, also another bundle's id.
func findBundle(all []api.AccessBundle, ref string) (api.AccessBundle, error) {
	for _, is := range []func(api.AccessBundle) bool{
		func(b api.AccessBundle) bool { return b.Id == ref }, func(b api.AccessBundle) bool { return b.Name == ref },
	} {
		if i := slices.IndexFunc(all, is); i >= 0 {
			return all[i], nil
		}
	}
	return api.AccessBundle{}, clierr.Usage("you have no access bundle " + output.Clean(ref) + "; `kelso bundle list` shows yours")
}

func (inv *invocation) bundleArg(ctx context.Context) (*session, api.AccessBundle, error) {
	s, err := inv.open()
	if err != nil {
		return nil, api.AccessBundle{}, err
	}
	all, err := listBundles(ctx, s)
	if err != nil {
		return nil, api.AccessBundle{}, err
	}
	b, err := findBundle(all, inv.str("bundle"))
	return s, b, err
}

// entryName is how an entry is named to the person: one they can't use any more may have no label for them.
func entryName(e api.AccessBundleEntry) string {
	if e.Label != nil {
		return output.Clean(*e.Label)
	}
	return e.Connection
}

func (inv *invocation) printBundle(b api.AccessBundle) error {
	if inv.mode == output.JSON {
		return inv.print(b, nil)
	}
	inv.note("%s (%s)", output.Clean(b.Name), b.Id)
	if b.Description != nil {
		inv.note("%s", output.Clean(*b.Description))
	}
	if len(b.Agents) > 0 {
		names := make([]string, 0, len(b.Agents))
		for _, a := range b.Agents {
			names = append(names, output.Clean(a.Name))
		}
		inv.note("Agents authorized from it: %s. They keep what they have when it changes.", strings.Join(names, ", "))
	}
	return inv.print(b.Entries, bundleEntryColumns)
}

func runBundleList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	all, err := listBundles(ctx, s)
	if err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(all, nil)
	}
	rows := make([]map[string]any, 0, len(all))
	for _, b := range all {
		names := make([]string, 0, len(b.Entries))
		for _, e := range b.Entries {
			if e.State != api.AccessBundleEntryStateUsable {
				names = append(names, entryName(e)+" ("+string(e.State)+")")
			} else {
				names = append(names, entryName(e))
			}
		}
		rows = append(rows, map[string]any{"id": b.Id, "name": b.Name, "connections": strings.Join(names, ", "), "agents": len(b.Agents)})
	}
	return inv.print(rows, bundleColumns)
}

func bundleItems(refs []string) []api.AccessBundleItem {
	out := make([]api.AccessBundleItem, 0, len(refs))
	for _, r := range refs {
		out = append(out, api.AccessBundleItem{Connection: r})
	}
	return out
}

func runBundleCreate(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.AccessBundleCreate{Name: inv.str("name"), Entries: bundleItems(splitList(inv.str("connections")))}
	if d := inv.str("description"); d != "" {
		body.Description = &d
	}
	key := newIdempotencyKey()
	r, err := s.api().CreateAccessBundleWithResponse(ctx, &api.CreateAccessBundleParams{IdempotencyKey: &key}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	return inv.printBundle(*r.JSON201)
}

func runBundleEdit(ctx context.Context, inv *invocation) error {
	add, remove := splitList(inv.str("add")), splitList(inv.str("remove"))
	if len(add) == 0 && len(remove) == 0 && !inv.res.Set["name"] && !inv.res.Set["description"] {
		return clierr.Usage("nothing to change: give --add, --remove, --name or --description")
	}
	s, b, err := inv.bundleArg(ctx)
	if err != nil {
		return err
	}
	entries := b.Entries
	for _, ref := range remove {
		n := len(entries)
		entries = slices.DeleteFunc(slices.Clone(entries), func(e api.AccessBundleEntry) bool {
			return e.Connection == ref || e.Label != nil && *e.Label == ref
		})
		if len(entries) == n {
			return clierr.Usage("--remove: " + output.Clean(ref) + " isn't in " + output.Clean(b.Name) + "; `kelso bundle show " + b.Id + "` lists its connections")
		}
	}
	refs := make([]string, 0, len(entries)+len(add))
	for _, e := range entries {
		refs = append(refs, e.Connection)
	}
	body := api.AccessBundleUpdate{Name: b.Name, Description: b.Description, Version: b.Version, Entries: bundleItems(append(refs, add...))}
	if inv.res.Set["name"] {
		body.Name = inv.str("name")
	}
	if inv.res.Set["description"] {
		d := inv.str("description")
		body.Description = &d
	}
	r, err := s.api().UpdateAccessBundleWithResponse(ctx, b.Id, nil, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if len(add)+len(remove) > 0 && len(b.Agents) > 0 {
		inv.note("%s", bundleKept)
	}
	return inv.printBundle(*r.JSON200)
}

// fromBundles adds the connections of the named bundles to conns, those beside them, and returns the bundles' ids. A connection
// from a bundle goes by its id, in may too: a limit given beside the bundle holds for it. What it leaves out is said, never
// dropped in silence, and a bundle with nothing left is refused.
func (inv *invocation) fromBundles(ctx context.Context, s *session, refs []string, conns *[]string, may api.ConnectionRights) (bundles []string, err error) {
	all, err := listBundles(ctx, s)
	if err != nil {
		return nil, err
	}
	beside := *conns
	var connections, names, sum []string
	for _, ref := range refs {
		b, err := findBundle(all, ref)
		if err != nil {
			return nil, err
		}
		if slices.Contains(bundles, b.Id) {
			continue
		}
		bundles, names = append(bundles, b.Id), append(names, output.Clean(b.Name))
		usable := 0
		for _, e := range b.Entries {
			if e.State != api.AccessBundleEntryStateUsable {
				inv.note("Left out of %s: %s (%s).", output.Clean(b.Name), entryName(e), e.State)
				continue
			}
			usable++
			if slices.Contains(connections, e.Connection) {
				continue
			}
			connections, sum = append(connections, e.Connection), append(sum, entryName(e))
			if e.Label != nil && slices.Contains(beside, *e.Label) {
				limit, limited := may[*e.Label]
				if slices.Contains(beside, e.Connection) && (limited || may[e.Connection] != nil) {
					return nil, clierr.Usage("--connections names " + entryName(e) + " twice, with a limit")
				}
				if limited {
					delete(may, *e.Label)
					may[e.Connection] = limit
				}
			}
			beside = slices.DeleteFunc(beside, func(c string) bool { return c == e.Connection || e.Label != nil && c == *e.Label })
		}
		if usable == 0 {
			return nil, clierr.Usage("nothing in the access bundle " + output.Clean(b.Name) + " can be used; `kelso bundle show " + b.Id + "` says why")
		}
	}
	for _, c := range beside {
		connections, sum = append(connections, c), append(sum, output.Clean(c))
	}
	for i, c := range connections {
		sum[i] = sayLimit(sum[i], may[c])
	}
	inv.note("The agent can use: %s (from %s). Later changes of a bundle don't reach it.", strings.Join(sum, ", "), strings.Join(names, ", "))
	*conns = connections
	return bundles, nil
}
