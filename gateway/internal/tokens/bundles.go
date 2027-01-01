package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

var _ core.Bundles = (*Service)(nil)

const (
	maxBundles           = 100 // of one person
	maxBundleName        = 64  // characters
	maxBundleDescription = 200
	maxFollowed          = 16 // of one login
)

// ownLogin is the user p acts for when it is that person's own login: a web session, a device's login (kelso login), or its
// top level. An agent's or an app's isn't: what the person saved is a private list.
func ownLogin(p core.Principal) (string, error) {
	if user, err := accountUser(p); err == nil {
		return user, nil
	}
	if p.Kind == ids.KindDevice && p.App == "" && p.Family != "" && len(p.Chain.IDs) == 2 && p.Chain.IDs[1] == p.ID {
		return string(p.Root()), nil
	}
	return "", kelso.New(problem.InsufficientScope, "access bundles are managed with your own login, not by an agent or an app")
}

// asOwner runs fn for the person whose own login p is, as long as they are a member: a request may have been let in just before
// they left. A change also waits for a leave that has begun, and a leave for the change.
func (s *Service) asOwner(ctx context.Context, p core.Principal, change bool, fn func(q *store.Queries, user string) error) error {
	user, err := ownLogin(p)
	if err != nil {
		return err
	}
	return s.asCaller(ctx, p, func(q *store.Queries, _ *caller) error {
		if change {
			if err := lockOwner(ctx, q, p.Workspace, user); err != nil {
				return err
			}
			return fn(q, user)
		}
		active, err := q.MemberActiveUsers(ctx, string(p.Workspace), []string{user})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(active) == 0 {
			return errRevoked
		}
		return fn(q, user)
	})
}

// lockOwner holds an active member's row. Every change of their bundles does, and every new login that follows one, so that a
// change knows all the logins it reaches, and such a login the bundle as its person was shown it.
func lockOwner(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user string) error {
	active, err := q.LockBundleOwner(ctx, string(wsp), user)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if len(active) == 0 {
		return errRevoked
	}
	return nil
}

// ListBundles implements core.Bundles.
func (s *Service) ListBundles(ctx context.Context, p core.Principal) (out []core.Bundle, err error) {
	err = s.asOwner(ctx, p, false, func(q *store.Queries, user string) error {
		out, err = bundlesOf(ctx, q, p, user)
		return err
	})
	return out, err
}

// GetBundle implements core.Bundles.
func (s *Service) GetBundle(ctx context.Context, p core.Principal, id string) (out core.Bundle, err error) {
	err = s.asOwner(ctx, p, false, func(q *store.Queries, user string) error {
		out, err = bundleOf(ctx, q, p, user, id)
		return err
	})
	return out, err
}

// CreateBundle implements core.Bundles.
func (s *Service) CreateBundle(ctx context.Context, p core.Principal, w core.BundleWrite) (out core.Bundle, err error) {
	if err := checkBundle(&w); err != nil {
		return out, err
	}
	err = s.asOwner(ctx, p, true, func(q *store.Queries, user string) error {
		have, err := q.ListAccessBundles(ctx, string(p.Workspace), user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(have) >= maxBundles {
			return kelso.New(problem.Conflict, "you have 100 bundles, which is the most; delete one first")
		}
		conns, err := bundleConnections(ctx, q, p, user, nil, w.Connections)
		if err != nil {
			return err
		}
		b, err := q.InsertAccessBundle(ctx, store.InsertAccessBundleParams{WorkspaceID: string(p.Workspace), ID: ids.New(ids.PrefixBundle),
			Owner: user, Name: w.Name, Description: w.Description})
		if err != nil {
			return bundleNameTaken(err)
		}
		if err := q.SetAccessBundleEntries(ctx, string(p.Workspace), b.ID, conns); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out, err = bundleOf(ctx, q, p, user, b.ID)
		return err
	})
	return out, err
}

// UpdateBundle implements core.Bundles.
func (s *Service) UpdateBundle(ctx context.Context, p core.Principal, id string, w core.BundleWrite) (out core.Bundle, err error) {
	if err := checkBundle(&w); err != nil {
		return out, err
	}
	err = s.asOwner(ctx, p, true, func(q *store.Queries, user string) error {
		was, err := bundleOf(ctx, q, p, user, id)
		if err != nil {
			return err
		}
		conns, err := bundleConnections(ctx, q, p, user, was.Entries, w.Connections)
		if err != nil {
			return err
		}
		lines, err := widening(ctx, q, p, user, was, conns)
		if err != nil {
			return err
		}
		if len(lines) > 0 && !core.SteppedUp(ctx) {
			return kelso.New(problem.StepUpRequired, "logins follow this bundle, and what you add reaches them at once")
		}
		if err := core.ShownMatches(ctx, lines); err != nil {
			return err
		}
		if _, err := q.UpdateAccessBundle(ctx, store.UpdateAccessBundleParams{WorkspaceID: string(p.Workspace), Owner: user, ID: id,
			Name: w.Name, Description: w.Description, Version: int32(w.Version)}); err != nil { // #nosec G115 -- the API's int32
			if store.IsNotFound(err) {
				return kelso.New(problem.Conflict, "the bundle was changed meanwhile: load it again")
			}
			return bundleNameTaken(err)
		}
		if err := q.SetAccessBundleEntries(ctx, string(p.Workspace), id, conns); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if out, err = bundleOf(ctx, q, p, user, id); err != nil {
			return err
		}
		return s.followedChanged(ctx, q, p, "bundle.changed", was, out)
	})
	return out, err
}

// BundleStepUpDetails implements core.Bundles.
func (s *Service) BundleStepUpDetails(ctx context.Context, p core.Principal, id string, w core.BundleWrite) (lines []string, err error) {
	if err := checkBundle(&w); err != nil {
		return nil, err
	}
	err = s.asOwner(ctx, p, false, func(q *store.Queries, user string) error {
		was, err := bundleOf(ctx, q, p, user, id)
		if err != nil {
			return err
		}
		conns, err := bundleConnections(ctx, q, p, user, was.Entries, w.Connections)
		if err != nil {
			return err
		}
		lines, err = widening(ctx, q, p, user, was, conns)
		return err
	})
	return lines, err
}

// widening is what a person confirms before b holds conns: what is added, and everyone it reaches at once. Nil when nothing is
// added, or it reaches nobody. A connection that was taken out before is added like any other. What a follower lent with a list of
// its own can reach it again too, so the last line says so.
func widening(ctx context.Context, q *store.Queries, p core.Principal, user string, b core.Bundle, conns []string) ([]string, error) {
	added := slices.DeleteFunc(slices.Clone(conns), func(id string) bool {
		return slices.ContainsFunc(b.Entries, func(e core.BundleEntry) bool { return string(e.Connection) == id })
	})
	reached := slices.DeleteFunc(slices.Clone(b.Followers), func(f core.Follower) bool { // who has lost all of it gets nothing
		return !slices.ContainsFunc(added, func(id string) bool { return !slices.Contains(f.Lost, id) })
	})
	if len(added) == 0 || len(reached) == 0 {
		return nil, nil
	}
	rows, err := q.ListUsableConnections(ctx, string(p.Workspace), false, added, user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	lines := []string{"Access bundle: " + strconv.QuoteToGraphic(b.Name) + " (" + b.ID + ")"}
	for _, c := range rows {
		lines = append(lines, "Added: "+c.Label+" ("+c.Connector+", "+c.ID+")")
	}
	for _, f := range reached {
		lines = append(lines, "Reaches it at once, with the rights it has: "+strconv.QuoteToGraphic(f.Name)+" ("+f.ID+")")
	}
	return append(lines, "And what these have lent to others"), nil
}

// followedChanged writes a change of a bundle to the audit log if logins follow it: it changes what they reach. now is empty when
// the bundle was deleted.
func (s *Service) followedChanged(ctx context.Context, q *store.Queries, p core.Principal, event string, was, now core.Bundle) error {
	if len(was.Followers) == 0 {
		return nil
	}
	only := func(a, b core.Bundle) []string {
		out := []string{}
		for _, e := range a.Entries {
			if !slices.ContainsFunc(b.Entries, func(x core.BundleEntry) bool { return x.Connection == e.Connection }) {
				out = append(out, string(e.Connection))
			}
		}
		return out
	}
	followers := make([]string, len(was.Followers))
	for i, f := range was.Followers {
		followers[i] = f.ID
	}
	return s.appendAudit(ctx, q, p.Workspace, event, map[string]any{"bundle": was.ID, "by": string(p.ID), "added": only(now, was),
		"removed": only(was, now), "followers": followers})
}

// DeleteBundle implements core.Bundles.
func (s *Service) DeleteBundle(ctx context.Context, p core.Principal, id string, shown core.ShownFollowers) error {
	return s.asOwner(ctx, p, true, func(q *store.Queries, user string) error {
		was, err := bundleOf(ctx, q, p, user, id)
		if err != nil {
			return err
		}
		for _, f := range was.Followers {
			if !slices.Contains(shown.All, f.ID) || f.OnlyThis && !slices.Contains(shown.OnlyThis, f.ID) {
				return kelso.New(problem.Conflict, "who follows the bundle, or what they lose with it, isn't what you were shown: look at it again")
			}
		}
		if _, err := q.DeleteAccessBundle(ctx, string(p.Workspace), user, id); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return s.followedChanged(ctx, q, p, "bundle.deleted", was, core.Bundle{})
	})
}

// checkBundle trims and checks what needs no database.
func checkBundle(w *core.BundleWrite) error {
	w.Name, w.Description = strings.TrimSpace(w.Name), strings.TrimSpace(w.Description)
	switch {
	case w.Name == "" || utf8.RuneCountInString(w.Name) > maxBundleName || !utf8.ValidString(w.Name) || strings.ContainsFunc(w.Name, isControl):
		return kelso.New(problem.InvalidInput, "name: 1 to 64 characters on one line")
	case utf8.RuneCountInString(w.Description) > maxBundleDescription || !utf8.ValidString(w.Description) || strings.ContainsFunc(w.Description, isControl):
		return kelso.New(problem.InvalidInput, "description: at most 200 characters on one line")
	case len(w.Connections) == 0:
		return kelso.New(problem.InvalidInput, "connections: choose at least one")
	}
	return invalidConnections(checkConnections(w.Connections))
}

func isControl(r rune) bool { return r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 }

func invalidConnections(err error) error {
	var ce limitError
	if errors.As(err, &ce) {
		return kelso.New(problem.InvalidInput, ce.Error())
	}
	return err
}

func bundleNameTaken(err error) error {
	if store.IsUniqueViolation(err) {
		return kelso.New(problem.Conflict, "you have a bundle with this name")
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// bundleConnections turns the connections somebody saves into ids. One that the bundle has already stays, by its id, also when
// it can't be used now; any other has to be usable by the person, within the limits of the login that asks.
func bundleConnections(ctx context.Context, q *store.Queries, p core.Principal, user string, has []core.BundleEntry, in []string) ([]string, error) {
	var kept, added []string
	for _, ref := range in {
		if slices.ContainsFunc(has, func(e core.BundleEntry) bool { return string(e.Connection) == ref }) {
			kept = append(kept, ref)
		} else {
			added = append(added, ref)
		}
	}
	found, _, err := connectionIDs(ctx, q, p.Workspace, core.PrincipalID(user), p.Constraints.Connections, added, nil)
	if err != nil {
		// Which one it is, by its place in the whole list.
		for i, ref := range in {
			if !slices.Contains(added, ref) {
				continue
			}
			if _, _, one := connectionIDs(ctx, q, p.Workspace, core.PrincipalID(user), p.Constraints.Connections, []string{ref}, nil); one != nil && errors.Is(one, ErrConstraintsFormat) {
				return nil, kelso.New(problem.InvalidInput, "connections: entry "+strconv.Itoa(i+1)+" names no connection you can use")
			}
		}
		return nil, invalidConnections(err)
	}
	out := append(kept, found...)
	slices.Sort(out)
	return slices.Compact(out), nil
}

func bundleOf(ctx context.Context, q *store.Queries, p core.Principal, user, id string) (core.Bundle, error) {
	all, err := bundlesOf(ctx, q, p, user)
	if err != nil {
		return core.Bundle{}, err
	}
	if i := slices.IndexFunc(all, func(b core.Bundle) bool { return b.ID == id }); i >= 0 {
		return all[i], nil
	}
	return core.Bundle{}, errNotFound("bundle")
}

// bundlesOf reads the user's bundles with what has become of their connections.
func bundlesOf(ctx context.Context, q *store.Queries, p core.Principal, user string) ([]core.Bundle, error) {
	wsp := string(p.Workspace)
	rows, err := q.ListAccessBundles(ctx, wsp, user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := make([]core.Bundle, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	at := map[string]*core.Bundle{}
	for i, r := range rows {
		out[i] = core.Bundle{ID: r.ID, Name: r.Name, Description: r.Description, Version: int(r.Version), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
		at[r.ID] = &out[i]
	}
	entries, err := q.ListAccessBundleEntries(ctx, wsp, user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	usable, err := q.ListUsableConnections(ctx, wsp, false, nil, user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	label, canUse := map[string]string{}, map[string]bool{}
	for _, c := range usable {
		if ConnectionAllowed(p.Constraints, core.ConnectionID(c.ID)) {
			label[c.ID], canUse[c.ID] = c.Label, c.Status != "disabled"
		}
	}
	for _, e := range entries {
		v := core.BundleEntry{Connection: core.ConnectionID(e.ConnectionID), Label: label[e.ConnectionID], State: core.EntryUsable}
		switch {
		case e.Status == "removed":
			v.State = core.EntryRemoved
		case !canUse[e.ConnectionID]:
			v.State = core.EntryUnavailable
		}
		at[e.BundleID].Entries = append(at[e.BundleID].Entries, v)
	}
	notes, err := q.ListAgentBundles(ctx, wsp, user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	for _, n := range notes {
		at[n.BundleID].Agents = append(at[n.BundleID].Agents, core.Named{ID: n.AgentID, Name: n.AgentName})
	}
	return out, followersOf(ctx, q, wsp, user, at, canUse)
}

// followersOf adds to each of the user's bundles who follows it, once for all their logins.
func followersOf(ctx context.Context, q *store.Queries, wsp, user string, at map[string]*core.Bundle, canUse map[string]bool) error {
	rows, err := q.ListFollowers(ctx, wsp, user)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	// What each login can use now, and from how many places it has it: its own list, and each bundle that it follows.
	type login struct {
		parent string
		own    constraintSet
		except []string // what was taken from it, or from one above it that follows too
		from   map[string]int
	}
	logins := map[string]*login{}
	for _, r := range rows {
		if logins[r.FamilyID] != nil {
			continue
		}
		l := &login{parent: deref(r.ParentFamilyID), from: map[string]int{}}
		if err := json.Unmarshal(r.Constraints, &l.own); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		logins[r.FamilyID] = l
	}
	for _, l := range logins {
		for up, hops := l, 0; up != nil && hops < MaxChainLen; up, hops = logins[up.parent], hops+1 {
			l.except = append(l.except, up.own.Except...)
		}
		for _, id := range l.own.Connections {
			if canUse[id] && !slices.Contains(l.except, id) {
				l.from[id] = 1
			}
		}
	}
	gives := func(l *login, bundle string) (out []string) {
		for _, e := range at[bundle].Entries {
			if id := string(e.Connection); e.State == core.EntryUsable && !slices.Contains(l.except, id) {
				out = append(out, id)
			}
		}
		return out
	}
	for _, r := range rows {
		for _, id := range gives(logins[r.FamilyID], r.BundleID) {
			logins[r.FamilyID].from[id]++
		}
	}
	for _, r := range rows {
		l, loses := logins[r.FamilyID], []core.ConnectionID(nil)
		for _, id := range gives(l, r.BundleID) {
			if l.from[id] == 1 {
				loses = append(loses, core.ConnectionID(id))
			}
		}
		only := len(loses) == len(l.from)
		b := at[r.BundleID]
		if n := len(b.Followers); n > 0 && b.Followers[n-1].ID == r.PrincipalID { // ordered by whose login it is
			f := &b.Followers[n-1]
			f.OnlyThis = f.OnlyThis && only
			f.Loses = append(f.Loses, loses...)
			slices.Sort(f.Loses)
			f.Loses = slices.Compact(f.Loses)
			f.Lost = slices.DeleteFunc(f.Lost, func(id string) bool { return !slices.Contains(l.except, id) })
			continue
		}
		b.Followers = append(b.Followers, core.Follower{Named: core.Named{ID: r.PrincipalID, Name: r.Name}, OnlyThis: only, Loses: loses, Lost: slices.Clone(l.except)})
	}
	return nil
}

// checkFollow checks what needs no database.
func checkFollow(in []core.FollowBundle) error {
	if len(in) == 0 || len(in) > maxFollowed {
		return ErrConstraintsFormat
	}
	for i, f := range in {
		if ids.Check(ids.PrefixBundle, f.Bundle) != nil || f.Version < 1 ||
			slices.ContainsFunc(in[:i], func(x core.FollowBundle) bool { return x.Bundle == f.Bundle }) {
			return ErrConstraintsFormat
		}
	}
	return nil
}

// follow gives the bundles that a new login of user follows, as their person was shown them, and holds them until the end of the
// transaction. req.Connections, already ids, are what it gets beside them.
func follow(ctx context.Context, q *store.Queries, p core.Principal, user string, req ConstraintRequest) ([]string, []core.Bundle, error) {
	if err := lockOwner(ctx, q, p.Workspace, user); err != nil {
		return nil, nil, err
	}
	all, err := bundlesOf(ctx, q, p, user)
	if err != nil {
		return nil, nil, err
	}
	var follows []string
	var out []core.Bundle
	usable := len(req.Connections) > 0
	for _, f := range req.Follow {
		i := slices.IndexFunc(all, func(b core.Bundle) bool { return b.ID == f.Bundle })
		if i < 0 {
			return nil, nil, errNotFound("bundle")
		}
		if all[i].Version != f.Version {
			return nil, nil, kelso.New(problem.Conflict, "the bundle was changed meanwhile: look at it again")
		}
		usable = usable || slices.ContainsFunc(all[i].Entries, func(e core.BundleEntry) bool { return e.State == core.EntryUsable })
		follows, out = append(follows, f.Bundle), append(out, all[i])
	}
	if !usable {
		return nil, nil, kelso.New(problem.InvalidInput, "nothing in the bundle can be used now")
	}
	return follows, out, nil
}

// followed are the bundles that each of the families follows.
func followed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, fams []store.TokenFamily) (map[string][]store.ListFollowedBundlesRow, error) {
	var some []string
	for _, f := range fams {
		if f.Reach == core.ReachBundles {
			some = append(some, f.ID)
		}
	}
	if len(some) == 0 {
		return nil, nil
	}
	rows, err := q.ListFollowedBundles(ctx, string(wsp), some)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := map[string][]store.ListFollowedBundlesRow{}
	for _, r := range rows {
		out[r.FamilyID] = append(out[r.FamilyID], r)
	}
	return out, nil
}

// noteBundles keeps which of the caller's bundles an agent was authorized from.
func noteBundles(ctx context.Context, q *store.Queries, p core.Principal, agent string, bundles []string) error {
	user, err := ownLogin(p)
	if err != nil {
		return err
	}
	slices.Sort(bundles)
	bundles = slices.Compact(bundles)
	n, err := q.NoteAgentBundles(ctx, agent, string(p.Workspace), user, bundles)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if int(n) != len(bundles) {
		return errNotFound("bundle")
	}
	return nil
}
