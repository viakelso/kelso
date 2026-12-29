package manifest

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// Route bases (09 Route bases): a route may name the fence prefix entry of its
// slot that its path is relative to (Route.Base, PollRequest.Base), so one credential reaches two API roots of one
// service (an account's mail and calendar). Without a base a route is relative to the slot's first prefix
// entry. Once a slot has a route that names a base, every route of that slot matches only under its own base, so a
// path of one API root can't be sent to the other.
//
// A base may also stand beside an exact entry of the slot (GitLab 1.7.0): a URL template without the trailing "/"
// under which an exact entry lies ("https://{config.host}/api" beside "https://{config.host}/api/graphql"). Lint
// requires such a route's base and path to spell the exact entry (base + path), so the route reaches that one URL
// and nothing else under the base: a GraphQL endpoint beside a REST root, which the fence names exactly rather than
// as a prefix, is a route of typed ops as a single-URL GraphQL API's is (Linear's), its documents pinned as there.

// ResolveBase returns the fence entry a route base names, filled with the connection's config: base "" is the
// slot's first prefix entry; otherwise base must be a prefix entry of the slot's fence, written exactly as in the
// manifest.
func ResolveBase(m Manifest, config map[string]string, slot, base string) (brokerlocal.FenceEntry, error) {
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	if err := CheckConfig(m, config); err != nil {
		return brokerlocal.FenceEntry{}, err
	}
	tpl, err := baseTemplate(m, slot, base)
	if err != nil {
		return brokerlocal.FenceEntry{}, err
	}
	return fillTemplate(tpl, func(name string) (string, error) {
		v, ok := config[name]
		if !ok {
			return "", fmt.Errorf("%w: config %q is required by the fence", ErrFence, name)
		}
		return v, nil
	})
}

// baseTemplate returns the fence template a base names in a slot: the first prefix entry for "", else base itself
// if it is a prefix entry of the slot.
func baseTemplate(m Manifest, slot, base string) (string, error) {
	for _, t := range m.Fence[slot] {
		if !strings.HasSuffix(t, "/") {
			continue
		}
		if base == "" || t == base {
			return t, nil
		}
	}
	if base == "" {
		return "", fmt.Errorf("%w: slot %q has no base", ErrOutsideBase, slot)
	}
	if besideBase(m, slot, base) {
		return base + "/", nil
	}
	return "", fmt.Errorf("%w: %q is not a prefix entry of slot %q", ErrOutsideBase, base, slot)
}

// besideBase reports whether base stands beside an exact entry of a slot: it doesn't end in "/" and an exact entry
// of the slot is one segment under it ("https://{config.host}/api" for "https://{config.host}/api/graphql").
func besideBase(m Manifest, slot, base string) bool {
	if base == "" || strings.HasSuffix(base, "/") {
		return false
	}
	return slices.ContainsFunc(m.Fence[slot], func(t string) bool {
		rest, ok := strings.CutPrefix(t, base+"/")
		return ok && rest != "" && !strings.Contains(rest, "/")
	})
}

// besideHolds reports whether a resolved base beside an exact entry holds an exact entry of the derived slot.
func (b *Bound) besideHolds(slot string, e brokerlocal.FenceEntry) bool {
	return slices.ContainsFunc(b.derived[slot], func(x brokerlocal.FenceEntry) bool {
		return !strings.HasSuffix(x.PathPrefix, "/") && x.Host == e.Host && samePort(x.Port, e.Port) &&
			strings.HasPrefix(x.PathPrefix, e.PathPrefix)
	})
}

// besideSpells reports whether a route's base beside an exact entry and its literal path spell that entry.
func besideSpells(m Manifest, slot, base, path string) bool {
	e := base + path
	return !strings.HasSuffix(e, "/") && !strings.ContainsAny(path, "{}*") && slices.Contains(m.Fence[slot], e)
}

// checkBesideRoute refuses, when a router is built, what lint refuses for a route whose base stands beside an exact
// entry, so a manifest that skipped lint (the broker doesn't lint what it loads) can't match such a route anywhere
// under the base but at that entry: base and path spell the entry, and the route pins its documents (the GraphQL
// endpoint such a base reaches takes only the pinned queries, as a single-URL GraphQL API's routes).
func checkBesideRoute(m Manifest, rt Route) error {
	slot := slotOf(rt)
	if rt.Base == "" || !besideBase(m, slot, rt.Base) {
		return nil
	}
	if !besideSpells(m, slot, rt.Base, rt.Path) {
		return fmt.Errorf("%w: %q: a base beside an exact entry takes the path that spells the entry", ErrInvalidRoutes, rt.Path)
	}
	if rt.Method != "POST" || len(rt.Documents) == 0 {
		return fmt.Errorf("%w: %q: a route on a base beside an exact entry is a POST that pins its documents", ErrInvalidRoutes, rt.Path)
	}
	return nil
}

func samePort(a, b *uint16) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// slotsWithBases returns the slots in which some route names a base. The default slot counts too when the raw tier
// names a base other than its first prefix entry (Raw.Bases): the fence entries such a tier needs
// must not become roots the routes match under.
func slotsWithBases(m Manifest) map[string]bool {
	out := map[string]bool{}
	first, _ := baseTemplate(m, brokerlocal.SlotDefault, "")
	other := func(base string) bool { return base != "" && strings.TrimSuffix(base, "/")+"/" != first }
	if m.Raw != nil && (other(m.Raw.Base) || len(m.Raw.Bases) > 0) {
		out[brokerlocal.SlotDefault] = true
	}
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			if rt.Base != "" {
				out[slotOf(rt)] = true
			}
		}
	}
	return out
}

// URLAt is URL relative to a named base of the slot (Route.Base; "" is the first prefix entry, as URL).
func (b *Bound) URLAt(slot, base, rel, rawQuery string) (netguard.Target, error) {
	if base == "" {
		return b.URL(slot, rel, rawQuery)
	}
	e, err := b.baseEntry(slot, base)
	if err != nil {
		return netguard.Target{}, err
	}
	if err := netguard.CheckPath(rel); err != nil {
		return netguard.Target{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/") + rel, RawQuery: rawQuery}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return netguard.ParseURL(t.String())
}

// baseEntry resolves a base of a slot with the bound config and checks it is one of the derived bases.
func (b *Bound) baseEntry(slot, base string) (brokerlocal.FenceEntry, error) {
	tpl, err := baseTemplate(b.r.m, slot, base)
	if err != nil {
		return brokerlocal.FenceEntry{}, err
	}
	e, err := fillTemplate(tpl, func(name string) (string, error) {
		v, ok := b.config[name]
		if !ok {
			return "", fmt.Errorf("%w: config %q is required by the fence", ErrFence, name)
		}
		return v, nil
	})
	if err != nil {
		return brokerlocal.FenceEntry{}, err
	}
	if besideBase(b.r.m, slot, base) {
		if !b.besideHolds(slot, e) {
			return brokerlocal.FenceEntry{}, fmt.Errorf("%w: %q", ErrOutsideBase, base)
		}
		return e, nil
	}
	if !slices.ContainsFunc(b.bases(slot), func(x brokerlocal.FenceEntry) bool { return sameEntry(x, e) }) {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: %q", ErrOutsideBase, base)
	}
	return e, nil
}

// matchBases returns the bases a typed call of op may lie under in a slot: the slot's prefix entries, and the bases
// beside an exact entry that the op's routes name.
func (b *Bound) matchBases(slot string, op Op) []brokerlocal.FenceEntry {
	out := b.bases(slot)
	for _, rt := range op.Routes {
		if slotOf(rt) != slot || !besideBase(b.r.m, slot, rt.Base) {
			continue
		}
		e, err := b.baseEntry(slot, rt.Base)
		if err == nil && !slices.ContainsFunc(out, func(x brokerlocal.FenceEntry) bool { return sameEntry(x, e) }) {
			out = append(out, e)
		}
	}
	return out
}

// underRouteBase reports whether a route may match a URL found under base: always in a slot without named bases,
// otherwise only under the route's own base.
func (b *Bound) underRouteBase(rt Route, base brokerlocal.FenceEntry) bool {
	slot := slotOf(rt)
	if !b.r.based[slot] {
		return true
	}
	want, err := b.baseEntry(slot, rt.Base)
	return err == nil && sameEntry(want, base)
}

func sameEntry(a, b brokerlocal.FenceEntry) bool {
	return brokerlocal.EntryCovers(a, b) && brokerlocal.EntryCovers(b, a)
}

// routeBase lints a route's base: a prefix entry of its slot's fence, or a base beside an exact entry that the base
// and the route's literal path spell (an exact entry, not a prefix one).
func (l *linter) routeBase(p, slot, base, path string) {
	if base == "" {
		return
	}
	if besideBase(l.m, slot, base) {
		if !besideSpells(l.m, slot, base, path) {
			l.add(p, "route_base", "a base beside an exact entry of slot %q takes the path that spells the entry", slot)
		}
		return
	}
	if _, err := baseTemplate(l.m, slot, base); err != nil {
		l.add(p, "route_base", "base must be a prefix entry of slot %q, written as in the fence", slot)
	}
}
