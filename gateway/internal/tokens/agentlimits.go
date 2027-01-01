package tokens

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// Changing what an agent may do that has its login already (05 Changing an agent's limits). Key and login stay.

var (
	errNoLoginToLimit   = kelso.New(problem.Conflict, "the agent has no login of its own, or it has ended: nothing to change")
	errLimitsUnreadable = kelso.New(problem.Conflict, "this version of kelso can't read the limits that the agent has; update it first")
	errLimitsChanged    = kelso.New(problem.Conflict, "the agent's limits changed in the meantime; look at them again")
	errLimitsByName     = kelso.New(problem.InvalidInput, "connections: a change names each connection by its id (con_…), not by its name; "+
		"GET /v1/connections/{name} shows it")
	errFollows = kelso.New(problem.Conflict, "the agent's login follows access bundles: here its connections, and what it may do on them, "+
		"can only be taken away. To give it more, change the bundle, or give the agent a new login with connections of your choice and remove this one")
	errOnlyInBundle = kelso.New(problem.Conflict, "may: a connection that the agent has only through an access bundle can't be limited for this agent "+
		"alone: take it away, or give the agent a new login with connections of your choice and remove this one")
)

// ownedFamily is a family of an agent's own login with the limits stored in it.
type ownedFamily struct {
	id, parent string // parent: the login it belongs to, "" for the login itself
	scopes     []string
	cons       constraintSet // what it reaches now, with what is in the bundles it follows
	stored     []byte
	follows    bool
}

func (f ownedFamily) readOnly() bool { return !slices.Contains(f.scopes, core.ScopeOpsWrite) }

// limitsOf are the living families of a's own logins, each login before what belongs to it. It locks them and a.
func (s *Service) limitsOf(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, a *store.Agent) ([]ownedFamily, core.AgentLimits, error) {
	rows, err := s.lockAgentAccess(ctx, q, wsp, a)
	if err != nil {
		return nil, core.AgentLimits{}, err
	}
	if a.Status != "active" {
		return nil, core.AgentLimits{}, errNotFound("agent")
	}
	stored := make([]store.TokenFamily, len(rows))
	for i, r := range rows {
		if stored[i], err = q.GetTokenFamily(ctx, string(wsp), r.ID); err != nil {
			return nil, core.AgentLimits{}, kelso.Wrap(problem.Internal, err, "")
		}
	}
	bundles, err := followed(ctx, q, wsp, stored)
	if err != nil {
		return nil, core.AgentLimits{}, err
	}
	var fams []ownedFamily
	out := core.AgentLimits{}
	out.ReadOnly = true
	out.PersonalOnly = true
	var version []string
	var first *ownedFamily
	var all bool
	conns, may, open := map[string]bool{}, map[string][]string{}, map[string]bool{} // open: a login has no limit there
	for _, f := range stored {
		o := ownedFamily{id: f.ID, parent: deref(f.ParentFamilyID), scopes: f.Scopes, stored: f.Constraints, follows: f.Reach == core.ReachBundles}
		var inBundles []string
		for _, b := range bundles[f.ID] {
			inBundles = append(inBundles, b.Connections...)
		}
		if o.cons, err = reached(f.Constraints, f.Reach, inBundles); err != nil {
			return nil, core.AgentLimits{}, errLimitsUnreadable
		}
		fams = append(fams, o)
		out.Following = out.Following || o.follows
		if o.parent != "" {
			continue
		}
		v := fmt.Sprintf("%s %d", f.ID, f.ConstraintsVersion)
		if o.follows { // a change of a bundle changes what the person looked at, and not the login
			v += fmt.Sprintf(" %q", o.cons.Connections)
		}
		version = append(version, v)
		for _, b := range bundles[f.ID] {
			if n := (core.Named{ID: b.BundleID, Name: b.Name}); !slices.Contains(out.Follows, n) {
				out.Follows = append(out.Follows, n)
			}
		}
		if first == nil {
			first = &o
		}
		out.Differ = out.Differ || !sameLimits(*first, o)
		out.ReadOnly = out.ReadOnly && o.readOnly()
		out.PersonalOnly = out.PersonalOnly && o.cons.Personal

	}
	if first == nil {
		return nil, core.AgentLimits{}, errNoLoginToLimit
	}
	for _, f := range fams {
		if f.parent != "" {
			continue
		}
		c := f.cons
		// A mixed union has no dynamic selector of its own. Show its current accounts rather than all accounts.
		if c.Personal && !out.PersonalOnly {
			own, err := q.PersonalConnectionIDs(ctx, string(wsp), deref(a.OwnerUserID))
			if err != nil {
				return nil, core.AgentLimits{}, err
			}
			version = append(version, fmt.Sprintf("personal accounts %q", own))
			if len(own) == 0 {
				own = []string{emptyMark}
			}
			c = intersect(c, constraintSet{Connections: own})
		}
		all = all || c.Connections == nil
		for _, con := range c.Connections {
			if con == emptyMark {
				continue
			}
			m, limited := c.May[con]
			conns[con], open[con], may[con] = true, open[con] || !limited, inOrder(append(may[con], m...))
		}
	}
	if !all {
		out.Connections = slices.AppendSeq([]string{}, maps.Keys(conns)) // empty, and not nil, for a login that reaches none now
		slices.Sort(out.Connections)
		maps.DeleteFunc(may, func(c string, _ []string) bool { return open[c] })
		if len(may) > 0 {
			out.May = may
		}
	}
	slices.SortFunc(out.Follows, func(a, b core.Named) int { return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID) })
	slices.Sort(version) // the families come by their last use, which changes no limit
	sum := sha256.Sum256([]byte(strings.Join(version, "\n")))
	out.Version = hex.EncodeToString(sum[:16])
	return fams, out, nil
}

func sameLimits(a, b ownedFamily) bool {
	return a.readOnly() == b.readOnly() && sameConnections(a.cons, b.cons)
}

func sameConnections(a, b constraintSet) bool {
	x, y := slices.Sorted(slices.Values(a.Connections)), slices.Sorted(slices.Values(b.Connections))
	return a.Personal == b.Personal && (a.Connections == nil) == (b.Connections == nil) && slices.Equal(x, y) &&
		maps.EqualFunc(a.May, b.May, func(x, y []string) bool { return slices.Equal(inOrder(x), inOrder(y)) })
}

// allows are the categories that c leaves on a connection, none when it isn't among c's.
func (c constraintSet) allows(con string) []string {
	if c.Connections == nil {
		return manifest.Categories
	}
	if !slices.Contains(c.Connections, con) {
		return nil
	}
	if may, limited := c.May[con]; limited {
		return may
	}
	return manifest.Categories
}

// limits says whether c allows less than everything on a connection, whatever everything is: a kind of call that is added later is
// outside a limit that names all there are now.
func (c constraintSet) limits(con string) bool {
	_, limited := c.May[con]
	return limited || c.Connections != nil && !slices.Contains(c.Connections, con)
}

// gained is what next allows and was doesn't: the categories on each connection of next's list, or every connection (all).
func gained(was, next constraintSet) (on map[string][]string, all bool) {
	on = map[string][]string{}
	for _, con := range next.Connections {
		if con == emptyMark {
			continue
		}
		had := was.allows(con)
		more := slices.DeleteFunc(slices.Clone(next.allows(con)), func(c string) bool { return slices.Contains(had, c) })
		if len(more) > 0 || was.limits(con) && !next.limits(con) {
			on[con] = more
		}
	}
	return on, next.Connections == nil && was.Connections != nil || was.Personal && !next.Personal
}

// ability is a kind of action on a connection through one scope: the operations, a raw door, or another use of what is there.
type ability struct{ scope, category string }

// needs are the scopes an ability takes. A raw door alone only reads (scopeFor, rawWrites).
func (a ability) needs() []string {
	if (a.scope == core.ScopeHTTPRaw || a.scope == core.ScopeGraphQLRaw) && a.category != manifest.CategoryRead {
		return []string{a.scope, core.ScopeOpsWrite}
	}
	return []string{a.scope}
}

// can are f's abilities on a connection whose entry leaves cats. A scope that acts on connections and is missing here could be given by
// a login that hasn't got it.
func (f ownedFamily) can(cats []string) []ability {
	var out []ability
	add := func(a ability) {
		if missingScopes(a.needs(), f.scopes) == nil {
			out = append(out, a)
		}
	}
	raw := func(tier core.Tier) bool { return OpAllowed(core.Constraints{Ops: f.cons.Ops}, string(tier)+".raw", 0) }
	if len(cats) > 0 {
		add(ability{scope: core.ScopeCatalogRead})
	}
	for _, c := range cats {
		if c == manifest.CategoryRead {
			for _, scope := range []string{core.ScopeOpsRead, core.ScopeEventsWatch, core.ScopeContentRelease} {
				add(ability{scope, c})
			}
		} else {
			add(ability{core.ScopeOpsWrite, c})
		}
		if raw(core.TierHTTP) {
			add(ability{core.ScopeHTTPRaw, c})
		}
		if raw(core.TierGraphQL) {
			add(ability{core.ScopeGraphQLRaw, c})
		}
	}
	return out
}

func without[T comparable](in, had []T) []T {
	return slices.DeleteFunc(slices.Clone(in), func(x T) bool { return slices.Contains(had, x) })
}

// heldByGiver checks that giver has whatever next can do and was can't, and returns the connections of next's list on which that is
// anything. Scopes and lists count together: the right to change things opens connections that no list mentions anew, and a wider list
// may open what the scopes allow already. What is only stored, and waits for that right, has to be within giver's list as well.
func heldByGiver(giver, was, next ownedFamily) ([]string, error) {
	tooMuch := kelso.New(problem.InvalidInput, "connections: more than your own login has")
	stored, all := gained(was.cons, next.cons)
	var fresh []ability // what next can do somewhere for the first time
	if was.readOnly() && !next.readOnly() {
		fresh = append(fresh, ability{core.ScopeOpsWrite, manifest.CategoryWrite})
	}
	if next.cons.Connections == nil || next.follows { // it reaches connections that no list names yet
		var had []ability
		if was.cons.Connections == nil || was.follows {
			had = was.can(manifest.Categories)
		}
		more := without(next.can(manifest.Categories), had)
		if (all || len(more) > 0) && giver.cons.Connections != nil {
			return nil, tooMuch
		}
		fresh = append(fresh, more...)
	}
	var on []string
	for _, con := range next.cons.Connections {
		if con == emptyMark {
			continue
		}
		more := without(next.can(next.cons.allows(con)), was.can(was.cons.allows(con)))
		cats, wider := stored[con]
		if !wider && len(more) == 0 {
			continue
		}
		cats = slices.Clone(cats)
		for _, a := range more {
			if a.category != "" {
				cats = append(cats, a.category)
			}
		}
		has := giver.cons.allows(con)
		if giver.cons.limits(con) && !next.cons.limits(con) || len(has) == 0 || len(without(cats, has)) > 0 {
			return nil, tooMuch
		}
		on, fresh = append(on, con), append(fresh, more...)
	}
	for _, a := range fresh {
		if missing := missingScopes(a.needs(), giver.scopes); len(missing) > 0 {
			detail := "the agent would get more than you can give: that takes " + strings.Join(missing, " ")
			if a.scope == core.ScopeHTTPRaw || a.scope == core.ScopeGraphQLRaw || a.scope == core.ScopeEventsWatch {
				detail += "; do it on the web, or after kelso login --admin with a --scope that names it" // none of these is in what the CLI asks for by itself
			}
			return nil, kelso.New(problem.InsufficientScope, detail)
		}
	}
	// An operation or address that giver's own login is kept from would be open to the agent there.
	if len(on) > 0 || len(fresh) > 0 || all {
		if g, n := giver.cons, next.cons; g.Ops != nil && (n.Ops == nil || !globsCovered(n.Ops, g.Ops)) ||
			g.IPAllow != nil && (n.IPAllow == nil || !prefixesCovered(n.IPAllow, g.IPAllow)) {
			return nil, kelso.New(problem.InvalidInput, "your own login is limited to some operations or addresses, and the agent isn't within them: "+
				"give it more from a login without that limit")
		}
	}
	return on, nil
}

// stillUsable refuses more on a connection that the person has lost: it would count once they can use it again. A removed one never comes
// back, so it may stay.
func stillUsable(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, root core.PrincipalID, widened []string) error {
	if len(widened) == 0 {
		return nil
	}
	rows, err := q.ListUsableConnections(ctx, string(wsp), true, widened, string(root))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	for _, con := range widened {
		if !slices.ContainsFunc(rows, func(r store.ListUsableConnectionsRow) bool { return r.ID == con }) {
			return kelso.New(problem.InvalidInput, "connections: you can't use "+con+" now, so the agent can't get more there: leave it out, "+
				"or give the agent no more there than it may do now")
		}
	}
	return nil
}

// limitsPlan is what a change of an agent's limits comes to.
type limitsPlan struct {
	agent   store.Agent
	was     core.AgentLimits
	next    core.LimitsOfAgent
	set     []ownedFamily // the families that change, as they will be
	loosens bool
	lines   []string // what a person confirms of a change that loosens
}

// planLimits checks a change of an agent's limits in q's transaction, in which it has locked the agent's logins. It changes nothing.
func (s *Service) planLimits(ctx context.Context, q *store.Queries, p core.Principal, st core.Standing, agent core.AgentID, version string,
	want core.LimitsOfAgent) (pl limitsPlan, err error) {
	a, err := ownAgentOf(ctx, q, p, agent)
	if err != nil {
		return pl, err
	}
	c, err := s.admitted(ctx, q, p, st)
	if err != nil {
		return pl, err
	}
	if version == "" { // after the caller: who may not change it is told that, whatever the request lacks
		return pl, kelso.New(problem.InvalidInput, "If-Match is required: the ETag of GET")
	}
	fams, was, err := s.limitsOf(ctx, q, p.Workspace, &a)
	if err != nil {
		return pl, err
	}
	if was.Version != version {
		return pl, errLimitsChanged
	}
	_, bound, err := rootBound(ctx, q, p.Workspace, c.root)
	if err != nil {
		return pl, err
	}
	giver := ownedFamily{scopes: bound}
	if c.lin != nil { // a login that was narrowed hands out no more than it holds
		giver.scopes, giver.cons = intersectScopes(bound, c.lin.scopes), c.lin.eff
		if giver.cons.Personal {
			own, e := q.PersonalConnectionIDs(ctx, string(p.Workspace), string(c.root))
			if e != nil {
				return pl, e
			}
			if len(own) == 0 {
				own = []string{emptyMark}
			}
			giver.cons = intersect(giver.cons, constraintSet{Connections: own})
		}
	}
	pl.agent, pl.was = a, was
	pl.next = core.LimitsOfAgent{ReadOnly: want.ReadOnly, PersonalOnly: want.PersonalOnly}
	if want.PersonalOnly && want.Connections != nil {
		return pl, kelso.New(problem.InvalidInput, "personal_only needs no connection list")
	}
	if want.Connections == nil && len(want.May) > 0 {
		return pl, kelso.New(problem.InvalidInput, mayError("name the connections in connections too").Error())
	}
	// A name can lead to another connection by the time the change is made, after a person confirmed it for this one.
	if slices.ContainsFunc(want.Connections, func(c string) bool { return ids.Check(ids.PrefixConnection, c) != nil }) {
		return pl, errLimitsByName
	}
	following, takes := was.Following, false // also when no bundle is left to follow: what is stored is still a follower's
	if following {                           // each login keeps what is left of its own
		pl.next.Connections, pl.next.May = was.Connections, was.May
		had, left := constraintSet{Connections: was.Connections, May: was.May}, constraintSet{Connections: want.Connections, May: want.May}
		if takes = !sameConnections(had, left); takes {
			if had.Connections == nil && left.Connections != nil { // beside the follower, one of its logins reaches every connection
				if left.Connections, _, err = connectionsNamed(ctx, q, p.Workspace, c.root, nil, nil, left.Connections); err != nil {
					var le limitError
					if errors.As(err, &le) {
						return pl, kelso.New(problem.InvalidInput, le.Error())
					}
					return pl, err
				}
			}
			if left, err = onlyLess(had, left); err != nil {
				return pl, err
			}
			pl.next.Connections, pl.next.May = left.Connections, left.May
		}
	} else if want.Connections != nil {
		reach := giver.cons.Connections
		if reach != nil {
			reach = append(slices.Clone(reach), was.Connections...)
		}
		var idOf map[string]string
		if pl.next.Connections, idOf, err = connectionsNamed(ctx, q, p.Workspace, c.root, reach, was.Connections, want.Connections); err == nil {
			pl.next.May, err = mayByID(want.May, idOf)
		}
		var le limitError
		if errors.As(err, &le) {
			return pl, kelso.New(problem.InvalidInput, le.Error())
		}
		if err != nil {
			return pl, err
		}
	}
	var widened []string              // connections on which some login gains
	login := map[string]ownedFamily{} // as they were
	for _, f := range fams {
		n := f
		if !following {
			n.cons.Personal = pl.next.PersonalOnly
			n.cons.Connections, n.cons.May = pl.next.Connections, pl.next.May // its other limits stay
		} else if takes {
			n.cons = intersect(f.cons, constraintSet{Personal: pl.next.PersonalOnly, Connections: pl.next.Connections, May: pl.next.May})
		}
		// What the person saw is what the logins may do together. Sent back beside other connections, it must not give a login that only
		// reads what another one has.
		if !following || want.ReadOnly != was.ReadOnly {
			n.scopes = withWrite(f.scopes, !pl.next.ReadOnly)
		}
		if f.parent == "" {
			login[f.id] = f
		} else if above, ok := login[f.parent]; !ok || !sameLimits(f, above) {
			continue // what belongs to a login follows it, unless it was made narrower: then it keeps its limits, as a helper does
		}
		if sameLimits(f, n) {
			continue
		}
		if len(n.scopes) == 0 {
			return pl, kelso.New(problem.InvalidInput, "read_only: the agent's login can only change things, so nothing would be left; remove the agent instead")
		}
		switch {
		case following && sameConnections(f.cons, n.cons): // what is stored stays
		case f.follows:
			own, err := stillFollowing(f.stored, f.cons, n.cons)
			var le limitError
			if errors.As(err, &le) {
				return pl, errOnlyInBundle
			}
			if err == nil {
				n.stored, err = json.Marshal(own)
			}
			if err != nil {
				return pl, kelso.Wrap(problem.Internal, err, "")
			}
		case following && n.cons.empty(): // beside one that follows, this one has a fixed list, and nothing would ever be in it again
			if f.parent != "" {
				continue // the login above it has lost them
			}
			return pl, kelso.New(problem.InvalidInput, "connections: nothing would be left for one of the agent's logins; remove the agent instead")
		default:
			if n.stored, err = json.Marshal(n.cons); err != nil || n.cons.Connections != nil && len(n.stored) > maxConstraintsLen {
				return pl, kelso.New(problem.InvalidInput, "connections: too long with their limits")
			}
		}
		on, all := gained(f.cons, n.cons)
		pl.loosens = pl.loosens || all || len(on) > 0 || f.readOnly() && !n.readOnly()
		more, err := heldByGiver(giver, f, n)
		if err != nil {
			return pl, err
		}
		widened = append(widened, more...)
		pl.set = append(pl.set, n)
	}
	if err := stillUsable(ctx, q, p.Workspace, c.root, widened); err != nil {
		return pl, err
	}
	if pl.loosens {
		pl.lines, err = pl.describe(ctx, q, p.Workspace, c.root)
	}
	return pl, err
}

// onlyLess is left with its limits in order, refused unless each connection and each category in it is among had's.
func onlyLess(had, left constraintSet) (constraintSet, error) {
	if left.Connections == nil {
		return left, errFollows
	}
	idOf := map[string]string{}
	for _, c := range left.Connections {
		idOf[c] = c
	}
	out := constraintSet{Connections: slices.AppendSeq([]string{}, maps.Keys(idOf))}
	slices.Sort(out.Connections)
	var err error
	if out.May, err = mayByID(left.May, idOf); err != nil {
		return left, kelso.New(problem.InvalidInput, err.Error())
	}
	if on, _ := gained(had, out); len(on) > 0 {
		return left, errFollows
	}
	return out, nil
}

func withWrite(scopes []string, write bool) []string {
	out := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == core.ScopeOpsWrite })
	if write {
		out = append(out, core.ScopeOpsWrite)
	}
	slices.Sort(out)
	return out
}

// describe says before and after of what changes, for a person who may read it on a phone.
func (pl limitsPlan) describe(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, root core.PrincipalID) ([]string, error) {
	was := constraintSet{Personal: pl.was.PersonalOnly, Connections: pl.was.Connections, May: pl.was.May}
	next := constraintSet{Personal: pl.next.PersonalOnly, Connections: pl.next.Connections, May: pl.next.May}
	out := []string{"Agent: " + pl.agent.Name + " (" + pl.agent.ID + ")"}
	rights := func(readOnly bool) string {
		if readOnly {
			return "only reads, on every connection"
		}
		return "may change things where its connections allow it"
	}
	if pl.was.Differ { // no "before" holds for all of them
		each := "each of them gets what follows"
		if pl.was.Following {
			each = "each keeps its own of what follows"
		}
		out = append(out, "Its logins have different limits now; "+each, "After: "+rights(pl.next.ReadOnly))
		was = constraintSet{}
	} else if pl.was.ReadOnly != pl.next.ReadOnly {
		out = append(out, "Before: "+rights(pl.was.ReadOnly), "After: "+rights(pl.next.ReadOnly))
	} else if pl.next.ReadOnly {
		out = append(out, "Still "+rights(true))
	}
	for _, b := range pl.was.Follows {
		out = append(out, "Still follows the access bundle "+strconv.QuoteToGraphic(b.Name)+" ("+b.ID+")")
	}
	refs := slices.Concat(was.Connections, next.Connections)
	names := map[string]string{}
	if len(refs) > 0 { // none would mean all of them
		rows, err := q.ListUsableConnections(ctx, string(wsp), true, refs, string(root))
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		for _, r := range rows {
			names[r.ID] = r.Label + " (" + r.Connector + ", " + r.ID + ")"
		}
	}
	// The right to change things counts on every connection, so each is named when it comes back.
	again := pl.was.ReadOnly && !pl.next.ReadOnly && !pl.was.Differ
	return append(out, yourReach.changed(was, next, pl.was.Differ, again, names)...), nil
}

// reachWords say what no limit means for an agent.
type reachWords struct{ every, free string }

var (
	yourReach      = reachWords{"all connections that you can use, also those you add later", "where it may do what you may"}
	workspaceReach = reachWords{"every shared connection, also those made later", "where it may do what the workspace's rules allow"}
)

// on says what c lets an agent do on a connection that it names.
func (w reachWords) on(c constraintSet, con string) string {
	if may, limited := c.May[con]; limited {
		return mayLine(may)
	}
	return w.free
}

// changed says what comes, goes and changes between two reaches, with names for the connections. Without a before that holds for all of
// the agent's logins (differ) it says only what comes. With
// again it names what stays too.
func (w reachWords) changed(was, next constraintSet, differ, again bool, names map[string]string) []string {
	if was.Personal || next.Personal {
		personal := "all of your own accounts, later ones too; no workspace accounts or other people's accounts"
		var out []string
		if was.Personal && next.Personal && !differ {
			return []string{"Still " + personal}
		}
		if was.Personal && !differ {
			out = append(out, "Before: "+personal)
		}
		if next.Personal {
			if !differ && !was.Personal {
				if was.Connections == nil {
					out = append(out, "Before: "+w.every)
				} else {
					out = append(out, fmt.Sprintf("Before: %d chosen connections", len(was.Connections)))
				}
			}
			out = append(out, "After: "+personal)
			if len(was.May) > 0 {
				out = append(out, "Limits on single connections end")
			}
			return out
		}
		if next.Connections == nil {
			return append(out, "After: "+w.every)
		}
		for _, con := range next.Connections {
			if con == emptyMark {
				continue
			}
			name := names[con]
			if name == "" {
				name = con + " (you can't use it now)"
			}
			out = append(out, "After: "+name+", "+w.on(next, con))
		}
		return out
	}
	var out []string
	switch {
	case differ && next.Connections == nil:
		return []string{"After: " + w.every}
	case differ:
	case was.Connections == nil && next.Connections == nil:
		return []string{"Still " + w.every}
	case was.Connections == nil:
		out = append(out, "Before: "+w.every)
	case next.Connections == nil:
		out = append(out, fmt.Sprintf("Before: %d chosen connections", len(was.Connections)), "After: "+w.every)
		if len(was.May) > 0 {
			out = append(out, "Limits on single connections end")
		}
		return out
	}
	same := 0
	for _, con := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(was.Connections, next.Connections)))) {
		name := names[con]
		if name == "" {
			name = con + " (you can't use it now)"
		}
		before, after := slices.Contains(was.Connections, con), slices.Contains(next.Connections, con)
		switch {
		case before && !after:
			out = append(out, "No longer: "+name)
		case was.Connections == nil:
			out = append(out, "After: "+name+", "+w.on(next, con))
		case !before:
			out = append(out, "New: "+name+", "+w.on(next, con))
		case w.on(was, con) != w.on(next, con):
			out = append(out, "Before: "+name+", "+w.on(was, con), "After: "+name+", "+w.on(next, con))
		case again:
			out = append(out, "Again: "+name+", "+w.on(next, con))
		default:
			same++
		}
	}
	if same > 0 {
		out = append(out, fmt.Sprintf("As before: %d of its connections", same))
	}
	return out
}

// AgentLimits implements core.DeviceAdmin.
func (s *Service) AgentLimits(ctx context.Context, p core.Principal, agent core.AgentID) (core.AgentLimits, error) {
	var out core.AgentLimits
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := ownAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		_, out, err = s.limitsOf(ctx, q, p.Workspace, &a)
		return err
	})
	return out, asKelso(err)
}

// AgentLimitsStepUpDetails says what a person confirms who loosens an agent's limits.
func (s *Service) AgentLimitsStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, version string, want core.LimitsOfAgent) ([]string, error) {
	var out []string
	st := s.standing(ctx, p.Workspace)
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		pl, err := s.planLimits(ctx, q, p, st, agent, version, want)
		out = pl.lines
		return err
	})
	return out, st.Fault(asKelso(err), p.DPoP)
}

// SetAgentLimits implements core.DeviceAdmin. The next request of the agent, of a helper and of its watches reads the new limits, and
// so does an approval that waits, before its call runs. Helpers keep the narrower copy they were made with, so that they
// get back what they were lent, at the most.
func (s *Service) SetAgentLimits(ctx context.Context, p core.Principal, agent core.AgentID, version string, want core.LimitsOfAgent,
	stepped bool) (core.AgentLimits, error) {
	var out core.AgentLimits
	st := s.standing(ctx, p.Workspace)
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		pl, err := s.planLimits(ctx, q, p, st, agent, version, want)
		if err != nil {
			return err
		}
		if pl.loosens && !stepped {
			return kelso.New(problem.StepUpRequired, "more than the agent may do now needs step-up")
		}
		if pl.loosens {
			if err := core.ShownMatches(ctx, pl.lines); err != nil {
				return err
			}
		}
		if len(pl.set) == 0 {
			out = pl.was
			return nil
		}
		for _, f := range pl.set {
			if n, err := q.SetFamilyLimits(ctx, store.SetFamilyLimitsParams{Constraints: f.stored, Scopes: f.scopes, Follows: f.follows,
				WorkspaceID: string(p.Workspace), ID: f.id}); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			} else if n == 0 {
				return errLimitsChanged
			}
		}
		if !sameConnections(constraintSet{Personal: pl.was.PersonalOnly, Connections: pl.was.Connections, May: pl.was.May}, constraintSet{Personal: pl.next.PersonalOnly, Connections: pl.next.Connections, May: pl.next.May}) {
			if err := q.ForgetAgentBundles(ctx, string(p.Workspace), pl.agent.ID); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		if _, out, err = s.limitsOf(ctx, q, p.Workspace, &pl.agent); err != nil {
			return err
		}
		return s.appendAudit(ctx, q, p.Workspace, "agent.limits_changed", map[string]any{"agent": pl.agent.ID, "by": string(p.ID),
			"loosens": pl.loosens, "from": auditLimits(pl.was.LimitsOfAgent), "to": auditLimits(pl.next)})
	})
	return out, st.Fault(asKelso(err), p.DPoP)
}

func auditLimits(l core.LimitsOfAgent) map[string]any {
	out := map[string]any{"connections": l.Connections, "read_only": l.ReadOnly}
	if l.PersonalOnly {
		out["personal_only"] = true
	}
	if len(l.May) > 0 {
		out["may"] = l.May
	}
	return out
}
