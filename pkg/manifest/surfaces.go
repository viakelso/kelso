package manifest

// API surfaces (31 Several API surfaces; ADR-0059). A connection is one account at
// one service; a service whose one sign-in serves several products (an Atlassian site's Jira and Confluence) declares
// each product as a surface: an id, a title for people, and its bases, the fence entries of the default slot its API
// lives under. Surfaces share the connection's slot and account pin.
//
// A manifest with surfaces names them in ids: an op, pattern, watch kind or item type is
// <connector>.<surface>.<…> ("atlassian.confluence.page.get"), so the service stays an id's first segment everywhere
// and the surface is its second. Lint keeps each surface to its own API:
//
//   - every route of an op lies under one of its surface's bases (Route.Base, or the slot's first prefix entry for
//     a route without one; a file route on a file host is the file host's, not a surface's);
//   - an HTTP pattern's path, under the raw tier's base, lies under one of its surface's prefix bases, and an MCP
//     pattern's surface has the MCP server's URL among its bases;
//   - no base belongs to two surfaces.
//
// The broker needs nothing new: it already matches each route under its own base. Closing a surface for a
// connection is its ceiling's op list ("atlassian.jira.*"), which the broker enforces for typed ops.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Surface is one API surface of a connector's service.
type Surface struct {
	ID    string   `json:"id"`    // lower-case; the second segment of the ids of its ops
	Title string   `json:"title"` // the product's name for people ("Confluence")
	Bases []string `json:"bases"` // fence entries of the default slot, as written in the fence
}

// surfaceIDRE is the shape of a surface id.
var surfaceIDRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// SurfaceOf returns the surface an id of m names (its second segment) when m declares surfaces.
func SurfaceOf(m Manifest, id string) (Surface, bool) {
	segs := strings.Split(id, ".")
	if len(segs) < 2 || segs[0] != m.ID {
		return Surface{}, false
	}
	for _, s := range m.Surfaces {
		if s.ID == segs[1] {
			return s, true
		}
	}
	return Surface{}, false
}

// surfaces lints the surfaces section and, when it is set, the surface of every op, pattern, watch kind and item
// type.
func (l *linter) surfaces() {
	m := l.m
	if len(m.Surfaces) == 0 {
		return
	}
	fence := m.Fence["default"]
	ids := map[string]bool{}
	owner := map[string]string{}
	for i, s := range m.Surfaces {
		p := fmt.Sprintf("surfaces[%d]", i)
		switch {
		case !surfaceIDRE.MatchString(s.ID):
			l.add(p+".id", "surface_id", "surface ids are lower-case letters, digits and '_', starting with a letter")
		case ids[s.ID]:
			l.add(p+".id", "surface_id", "surface %q appears twice", s.ID)
		}
		ids[s.ID] = true
		if strings.TrimSpace(s.Title) == "" {
			l.add(p+".title", "surface_title", "a surface has a title for people")
		}
		if len(s.Bases) == 0 {
			l.add(p+".bases", "surface_bases", "a surface names at least one base")
		}
		for j, b := range s.Bases {
			bp := fmt.Sprintf("%s.bases[%d]", p, j)
			if !slices.Contains(fence, b) {
				l.add(bp, "surface_bases", "%q is not an entry of the default slot's fence", b)
			}
			if o, ok := owner[b]; ok && o != s.ID {
				l.add(bp, "surface_bases", "%q is a base of surface %q too", b, o)
			}
			owner[b] = s.ID
		}
	}
	for i, op := range m.Ops {
		p := fmt.Sprintf("ops[%d]", i)
		s, ok := SurfaceOf(m, op.ID)
		if !ok {
			l.add(p+".id", "op_surface", "op ids are <connector>.<surface>.<noun>[.<sub-noun>].<verb> with a declared surface")
			continue
		}
		for j, r := range op.Routes {
			if r.Host != "" || r.Tool != nil {
				continue // a file host's route, or a tool, which has no base
			}
			if !routeOnSurface(m, r, s) {
				l.add(fmt.Sprintf("%s.routes[%d]", p, j), "op_surface_route", "the route lies outside surface %q's bases", s.ID)
			}
		}
		if id := op.Identity; id != nil {
			if t, ok := SurfaceOf(m, id.Type); !ok || t.ID != s.ID || len(strings.Split(id.Type, ".")) < 3 {
				l.add(p+".identity.type", "op_identity_type", "item types are <connector>.<surface>.<noun> of the op's surface %q", s.ID)
			}
		}
	}
	for i, pt := range m.Patterns {
		p := fmt.Sprintf("patterns[%d]", i)
		s, ok := SurfaceOf(m, pt.ID)
		switch {
		case !ok:
			l.add(p+".id", "pattern_surface", "pattern ids are <connector>.<surface>.<…> with a declared surface")
		case pt.Match.HTTP != nil && (m.Raw == nil || !underBases(m.Raw.Base+pt.Match.HTTP.Path, s.Bases)):
			l.add(p+".match.http.path", "pattern_surface", "the path lies outside surface %q's bases", s.ID)
		case pt.Match.MCP != nil && !toolsOnSurface(m, pt.Match.MCP.Tools, s):
			l.add(p+".match.mcp", "pattern_surface", "surface %q is not the MCP server's", s.ID)
		}
	}
	for name := range m.Watches {
		if _, ok := SurfaceOf(m, name); !ok {
			l.add("watches."+name, "watch_surface", "watch kinds are <connector>.<surface>.<noun>.<change> with a declared surface")
		}
	}
}

// toolsOnSurface reports whether every tool glob names a server at one of s's bases.
func toolsOnSurface(m Manifest, globs []string, s Surface) bool {
	return !slices.ContainsFunc(globs, func(g string) bool {
		id, _ := SplitTool(g)
		server, ok := m.MCPServer(id)
		return !ok || !slices.Contains(s.Bases, server.URL)
	})
}

// routeOnSurface reports whether a route of the default slot lies under one of s's bases: its base as written, or
// the slot's first prefix entry for a route without one.
func routeOnSurface(m Manifest, r Route, s Surface) bool {
	if r.Slot != "" && r.Slot != "default" {
		return false
	}
	base := r.Base
	if base == "" {
		t, err := baseTemplate(m, "default", "")
		if err != nil {
			return false
		}
		base = t
	}
	return slices.Contains(s.Bases, base)
}

// underBases reports whether url (a template) lies under one of the prefix entries among bases.
func underBases(url string, bases []string) bool {
	return slices.ContainsFunc(bases, func(b string) bool {
		return strings.HasSuffix(b, "/") && strings.HasPrefix(url, b)
	})
}
