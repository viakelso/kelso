package manifest

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// ErrOutsideBase is returned when a URL lies under no fence base of the route's slot.
var ErrOutsideBase = errors.New("manifest: url under no fence base of the slot")

// Bound is a Router bound to one connection's config. Route bases are the manifest's fence templates filled with
// that config (ResolveFence), so they don't move when the connection record's fence is narrowed. Bound decides
// step 8 (which route a URL is) only; the caller still checks the URL against the record's fence for step 10
// (brokerlocal.InFence), which is where narrowing takes effect. Immutable and safe for concurrent use.
type Bound struct {
	r        *Router
	derived  map[string][]brokerlocal.FenceEntry // the manifest's fence resolved with the config
	rawBases []brokerlocal.FenceEntry            // per raw base (Router.raws), filled with the config
	config   map[string]string                   // for route bases (base.go)
}

// Bind binds the router to a connection's config (the connection record's Config).
func (r *Router) Bind(config map[string]string) (*Bound, error) {
	derived, err := ResolveFence(r.m, config)
	if err != nil {
		return nil, err
	}
	b := &Bound{r: r, derived: derived, config: maps.Clone(config)}
	for _, rb := range r.raws {
		e, err := fillTemplate(strings.TrimSuffix(rb.Base, "/")+"/", func(name string) (string, error) {
			v, ok := config[name]
			if !ok {
				return "", fmt.Errorf("%w: config %q is required by the raw base", ErrFence, name)
			}
			return v, nil
		})
		if err != nil {
			return nil, err
		}
		b.rawBases = append(b.rawBases, e)
	}
	return b, nil
}

// Fence returns the manifest's fence resolved with the bound config: what a newly created record's fence must
// equal (06 Derived fields). The caller must not modify it.
func (b *Bound) Fence() map[string][]brokerlocal.FenceEntry { return b.derived }

// bases returns the prefix entries of a slot of the derived fence.
func (b *Bound) bases(slot string) []brokerlocal.FenceEntry {
	var out []brokerlocal.FenceEntry
	for _, e := range b.derived[slot] {
		if strings.HasSuffix(e.PathPrefix, "/") {
			out = append(out, e)
		}
	}
	return out
}

// relative returns t's path relative to base ("/x" under "/api/" for "/api/x"), if base holds t.
func relative(base brokerlocal.FenceEntry, t netguard.Target) (string, bool) {
	if !brokerlocal.EntryHolds(base, t) {
		return "", false
	}
	return t.Path[len(base.PathPrefix)-1:], true
}

// MatchOp matches a typed op call by its full URL: some route of the op, under some base of the route's slot (under
// the route's own base once the slot has routes that name one, base.go). A route on a file host (Route.Host) never
// matches here; MatchFileOp matches it on its host.
func (b *Bound) MatchOp(ref, method string, t netguard.Target) (RouteMatch, error) {
	if _, _, err := ParseOpRef(ref); err != nil {
		return RouteMatch{}, err
	}
	op, ok := b.r.Op(ref)
	if !ok {
		return RouteMatch{}, fmt.Errorf("%w: %s", ErrUnknownOp, ref)
	}
	lastErr := ErrOutsideBase
	seen := map[string]bool{}
	for _, rt := range op.Routes {
		slot := slotOf(rt)
		if seen[slot] {
			continue
		}
		seen[slot] = true
		for _, base := range b.matchBases(slot, op) {
			rel, ok := relative(base, t)
			if !ok {
				continue
			}
			m, err := b.r.MatchOp(ref, method, rel)
			if err == nil && m.Slot == slot && m.Route.Host == "" && b.underRouteBase(m.Route, base) {
				return m, nil
			}
			if err != nil {
				lastErr = err
			} else {
				lastErr = fmt.Errorf("%w: %s", ErrNoRoute, ref)
			}
		}
	}
	return RouteMatch{}, lastErr
}

// Classify classifies a raw HTTP request by its full URL: it must lie under a raw base whose prefixes hold the path
// relative to it; that path is classified by Router.Classify.
func (b *Bound) Classify(method string, t netguard.Target) (Class, error) {
	if !b.r.rawOn {
		return Class{}, ErrRawDisabled
	}
	unheld := ""
	for i, e := range b.rawBases {
		rel, ok := relative(e, t)
		if !ok {
			continue
		}
		switch rawBaseOf(b.r.raws, rel) {
		case i:
			return b.r.Classify(method, rel)
		case -1:
			if unheld == "" {
				unheld = rel
			}
		}
	}
	if unheld != "" {
		// No prefix holds it: Router.Classify says why (a bad path, the GraphQL path, outside the prefixes).
		if _, err := b.r.Classify(method, unheld); err != nil {
			return Class{}, err
		}
	}
	return Class{}, ErrOutsideRaw
}

// URL builds the full URL of a path relative to the first fence base of a slot, with an escaped query (may be
// empty). The path must pass netguard.CheckPath. The URL may still lie outside a narrowed record fence; step 10
// decides that.
func (b *Bound) URL(slot, rel, rawQuery string) (netguard.Target, error) {
	bases := b.bases(slot)
	if len(bases) == 0 {
		return netguard.Target{}, fmt.Errorf("%w: slot %q has no base", ErrOutsideBase, slot)
	}
	if err := netguard.CheckPath(rel); err != nil {
		return netguard.Target{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	base := bases[0]
	t := netguard.Target{Host: base.Host, Path: strings.TrimSuffix(base.PathPrefix, "/") + rel, RawQuery: rawQuery}
	if base.Port != nil {
		t.Port = *base.Port
	}
	// Round-trip through the parser so the result is a valid, normalised Target.
	return netguard.ParseURL(t.String())
}

// ProbeURL returns the URL of an identity probe (06 Identity probe): a path relative to the default slot's base,
// or an absolute URL that must lie inside some slot of the derived fence. The caller checks the record's fence.
func (b *Bound) ProbeURL(p Probe) (netguard.Target, error) {
	if p.Path != "" {
		return b.URL(brokerlocal.SlotDefault, p.Path, "")
	}
	t, err := netguard.ParseURL(p.URL)
	if err != nil {
		return netguard.Target{}, err
	}
	for _, entries := range b.derived {
		if brokerlocal.InFence(entries, t) {
			return t, nil
		}
	}
	return netguard.Target{}, fmt.Errorf("%w: probe url outside the fence", ErrOutsideBase)
}

// RawURL builds the full URL of a raw request: a path relative to its raw base (the one whose prefixes hold
// it), which must pass CheckRawPath,
// with an escaped query (may be empty). Classify then reads it back the same way.
func (b *Bound) RawURL(rel, rawQuery string) (netguard.Target, error) {
	if !b.r.rawOn {
		return netguard.Target{}, ErrRawDisabled
	}
	if err := CheckRawPath(rel, b.r.raw); err != nil {
		return netguard.Target{}, err
	}
	base := b.rawBases[rawBaseOf(b.r.raws, rel)]
	t := netguard.Target{Host: base.Host, Path: strings.TrimSuffix(base.PathPrefix, "/") + rel, RawQuery: rawQuery}
	if base.Port != nil {
		t.Port = *base.Port
	}
	return netguard.ParseURL(t.String())
}

// RawPath returns a raw request's path relative to its raw base (the one whose prefixes hold it), as Classify
// reads it; ok is false for a URL under no raw base.
func (b *Bound) RawPath(t netguard.Target) (string, bool) {
	for i, e := range b.rawBases {
		if rel, ok := relative(e, t); ok && rawBaseOf(b.r.raws, rel) == i {
			return rel, true
		}
	}
	return "", false
}

// GraphQLURL returns the URL of the GraphQL tier: graphql.path relative to graphql.base when the manifest names one
// (it must be an entry of the default fence or lie inside a prefix entry, as Lint requires), else to the default
// slot's first prefix entry.
func (b *Bound) GraphQLURL() (netguard.Target, error) {
	gq := b.r.m.GraphQL
	if gq == nil {
		return netguard.Target{}, ErrRawDisabled
	}
	if gq.Base == "" {
		return b.URL(brokerlocal.SlotDefault, gq.Path, "")
	}
	e, err := fillTemplate(strings.TrimSuffix(gq.Base, "/")+"/", func(name string) (string, error) {
		v, ok := b.config[name]
		if !ok {
			return "", fmt.Errorf("%w: config %q is required by the GraphQL base", ErrFence, name)
		}
		return v, nil
	})
	if err != nil {
		return netguard.Target{}, err
	}
	if err := netguard.CheckPath(gq.Path); err != nil {
		return netguard.Target{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/") + gq.Path}
	if e.Port != nil {
		t.Port = *e.Port
	}
	t, err = netguard.ParseURL(t.String())
	if err != nil {
		return netguard.Target{}, err
	}
	if !brokerlocal.InFence(b.derived[brokerlocal.SlotDefault], t) {
		return netguard.Target{}, fmt.Errorf("%w: the GraphQL url", ErrOutsideBase)
	}
	return t, nil
}
