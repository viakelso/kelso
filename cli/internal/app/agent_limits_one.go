package app

import (
	"context"
	"maps"
	"slices"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// limitsEdit is what --add and --remove of `kelso agent limits` name.
type limitsEdit struct {
	add    []string
	may    api.ConnectionRights // the limits of some of add
	remove []string
}

func (e limitsEdit) empty() bool { return len(e.add) == 0 && len(e.remove) == 0 }

// limitsEditOf reads the flags, and refuses what needs no look at the agent.
func limitsEditOf(inv *invocation) (limitsEdit, error) {
	var e limitsEdit
	for _, f := range []string{"add", "remove"} {
		if !inv.res.Set[f] {
			continue
		}
		if inv.res.Set["connections"] {
			return e, clierr.Usage("--connections is the whole new list; give it alone, or --add and --remove")
		}
		items := splitList(inv.str(f))
		conns, may, err := splitLimits("--"+f, items)
		switch {
		case err != nil:
			return e, err
		case len(conns) == 0:
			return e, clierr.Usage("--" + f + " names no connection")
		case slices.Contains(conns, "all"):
			return e, clierr.Usage("--" + f + " takes single connections; for every connection you can use, now and later, give --connections all")
		case f == "add":
			e.add, e.may = conns, may
		case len(may) > 0:
			return e, clierr.Usage("--remove takes the connection away whole, so it takes no limit")
		default:
			e.remove = conns
		}
	}
	return e, nil
}

// apply returns the list and the limits of now with what e names, by ids. What e doesn't name stays as the gateway gave it. Whatever
// can't be said for one connection alone is refused here with what to do instead; the gateway would take it for another change.
func (e limitsEdit) apply(ctx context.Context, inv *invocation, s *session, now api.AgentLimitsView) ([]string, api.ConnectionRights, error) {
	switch {
	case now.Following && len(e.add) > 0:
		return nil, nil, clierr.New("conflict", clierr.ExitUsage, "the agent's login follows access bundles, so nothing can be added to it here",
			"change the bundle, or give the agent a new login and remove this one")
	case !now.Following && now.Differ:
		return nil, nil, clierr.Usage("the agent's logins have different limits, and a change gives all of them the same: name the whole with --connections and " +
			"one of --read-only and --read-write")
	case now.Connections == nil && len(e.add) > 0:
		return nil, nil, clierr.Usage("the agent may use all connections you can use, now and later, so there is nothing to add; to limit it on some, " +
			"name those it may use with --connections")
	case now.Connections == nil:
		return nil, nil, clierr.Usage("the agent may use all connections you can use, now and later; to take one away, name those it keeps with --connections")
	}
	conns, may := slices.Clone(*now.Connections), api.ConnectionRights{}
	if now.May != nil {
		maps.Copy(may, *now.May)
	}
	gone, _, err := limitsByID(ctx, inv, s, "--remove", e.remove, nil)
	if err != nil {
		return nil, nil, err
	}
	for i, id := range gone {
		if !slices.Contains(conns, id) {
			return nil, nil, clierr.Usage("--remove: the agent doesn't have " + output.Clean(e.remove[i]))
		}
	}
	conns = slices.DeleteFunc(conns, func(id string) bool { return slices.Contains(gone, id) })
	for _, id := range gone {
		delete(may, id)
	}
	added, limits, err := limitsByID(ctx, inv, s, "--add", e.add, e.may)
	if err != nil {
		return nil, nil, err
	}
	for i, id := range added {
		limit, limited := limits[id]
		if slices.Contains(conns, id) {
			if was, before := may[id]; before != limited || !sameKinds(was, limit) {
				name := output.Clean(e.add[i])
				return nil, nil, clierr.Usage("--add: the agent has " + sayLimit(name, was) + " already; to change what it may do there, give --remove " + name + " beside it")
			}
			continue
		}
		conns = append(conns, id)
		if limited {
			may[id] = limit
		}
	}
	if len(conns) == 0 && !now.Following { // one that follows may get another from its bundle
		return nil, nil, clierr.Usage("that would leave the agent no connection: leave it at least one, or remove the agent (kelso agent remove)")
	}
	return conns, may, nil
}

// changes says whether conns and may, made from now, are anything else than now.
func changes(now api.AgentLimitsView, conns []string, may api.ConnectionRights) bool {
	var was api.ConnectionRights
	if now.May != nil {
		was = *now.May
	}
	return !slices.Equal(*now.Connections, conns) || !maps.EqualFunc(was, may, sameKinds)
}

func sameKinds(a, b []api.ActionCategory) bool {
	in := func(a, b []api.ActionCategory) bool {
		return !slices.ContainsFunc(a, func(c api.ActionCategory) bool { return !slices.Contains(b, c) })
	}
	return in(a, b) && in(b, a)
}
