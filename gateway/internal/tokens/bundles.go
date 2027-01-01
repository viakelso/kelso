package tokens

import (
	"context"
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
		var active []string
		var err error
		if change {
			active, err = q.LockBundleOwner(ctx, string(p.Workspace), user)
		} else {
			active, err = q.MemberActiveUsers(ctx, string(p.Workspace), []string{user})
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(active) == 0 {
			return errRevoked
		}
		return fn(q, user)
	})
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
		out, err = bundleOf(ctx, q, p, user, id)
		return err
	})
	return out, err
}

// DeleteBundle implements core.Bundles.
func (s *Service) DeleteBundle(ctx context.Context, p core.Principal, id string) error {
	return s.asOwner(ctx, p, true, func(q *store.Queries, user string) error {
		n, err := q.DeleteAccessBundle(ctx, string(p.Workspace), user, id)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if n == 0 {
			return errNotFound("bundle")
		}
		return nil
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
	label := map[string]string{}
	for _, c := range usable {
		if ConnectionAllowed(p.Constraints, core.ConnectionID(c.ID)) {
			label[c.ID] = c.Label
		}
	}
	for _, e := range entries {
		v := core.BundleEntry{Connection: core.ConnectionID(e.ConnectionID), Label: label[e.ConnectionID], State: core.EntryUsable}
		switch {
		case e.Status == "removed":
			v.State = core.EntryRemoved
		case v.Label == "" || e.Status == "disabled":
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
