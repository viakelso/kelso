package policy

import (
	"context"
	"maps"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
)

// The locks a connector suggests (manifest defaults.locks) and the setting for sensitive text. They are ordinary locks of
// the document, but they follow the setting: written while a connection holds sensitive text back, and gone once somebody
// lets it through. A lock that differs from them is a person's and holds under either.

// UseConnectorLocks tells a store that is not in use yet which locks each connector suggests, by connector.
func (s *Store) UseConnectorLocks(locks map[string][]core.DefaultLock) {
	s.ownLocks = map[string][]Lock{}
	for c, ls := range locks {
		for _, l := range ls {
			s.ownLocks[c] = append(s.ownLocks[c], Lock{Scope: maps.Clone(l.Scope), NeverPass: slices.Clone(l.NeverPass)})
		}
	}
}

// isOwn reports whether l, which names con, is one of its connector's own.
func isOwn(l Lock, con core.ConnectionRef, own []Lock) bool {
	return namesConnection(l.Connection, con) && slices.ContainsFunc(own, func(o Lock) bool {
		return maps.Equal(l.Scope, o.Scope) && containsAll(l.NeverPass, o.NeverPass) && containsAll(o.NeverPass, l.NeverPass)
	})
}

// withoutOwnLocks is m without the locks of con that are its connector's own: m itself when it has none.
func withoutOwnLocks(m *Masking, con core.ConnectionRef, own []Lock) *Masking {
	mine := func(l Lock) bool { return isOwn(l, con, own) }
	if m == nil || !slices.ContainsFunc(m.Locks, mine) {
		return m
	}
	out := *m
	out.Locks = slices.DeleteFunc(slices.Clone(m.Locks), mine)
	return &out
}

// setAsideLocks is doc without the connectors' own locks of those personal connections that let sensitive text through. The
// document keeps them, as its owner's entry decides and may hold the text back again.
func setAsideLocks(doc *Document, cons []PersonalConnection) *Document {
	perms, m := documentPermissions(doc), doc.Masking
	for _, c := range cons {
		if perms.sensitive(c.key()) == SensitiveMark {
			m = withoutOwnLocks(m, c.ref(), c.own)
		}
	}
	if m == doc.Masking {
		return doc
	}
	out := *doc
	out.Masking = m
	return &out
}

// connectorLocks are the locks the connector of a connection suggests.
type connectorLocks struct {
	con   core.ConnectionRef
	locks []Lock
}

// ownLocksOf are the locks the connectors of the workspace's shared connections suggest. A personal connection's
// follow its owner's entry (setAsideLocks).
func (s *Store) ownLocksOf(ctx context.Context, wsp core.WorkspaceID) ([]connectorLocks, error) {
	var out []connectorLocks
	if len(s.ownLocks) == 0 {
		return out, nil
	}
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionList(ctx, string(wsp))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, r := range rows {
			if own := s.ownLocks[r.Connector]; len(own) > 0 && r.Scope != scopePersonal {
				out = append(out, connectorLocks{core.ConnectionRef{ID: core.ConnectionID(r.ID), Label: r.Label, Connector: r.Connector}, own})
			}
		}
		return nil
	})
	return out, err
}

// followSensitive makes the connectors' own locks in next follow what its settings change against prev: a connection that
// lets sensitive text through now loses them, one that holds it back again gets them.
func followSensitive(prev, next *Document, own []connectorLocks) {
	was, is := documentPermissions(prev), documentPermissions(next)
	for _, o := range own {
		key := entryKey(o.con)
		if _, ok := next.Connections[key]; !ok || was.sensitive(key) == is.sensitive(key) {
			continue
		}
		if is.sensitive(key) == SensitiveMark {
			next.Masking = withoutOwnLocks(next.Masking, o.con, o.locks)
			continue
		}
		defaults := make([]core.DefaultLock, 0, len(o.locks))
		for _, l := range o.locks {
			defaults = append(defaults, core.DefaultLock{Scope: l.Scope, NeverPass: l.NeverPass})
		}
		addLocks(next, key, defaults)
	}
}

// sensitiveKinds are the classes a lock or a data rule can hold back although the setting lets them through.
var sensitiveKinds = []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}

// HoldsSensitive reports whether recognised sensitive text is held back on con, by the setting or by a lock or data rule.
func (p *Policy) HoldsSensitive(con core.ConnectionRef) bool {
	return p.perms == nil || p.perms.sensitive(entryKey(con)) != SensitiveMark || heldByRule(p.doc, con)
}

// heldByRule reports whether a lock or a data rule of doc holds sensitive text back on con although the
// setting lets it through: the settings view names it, as the setting alone would promise too much.
func heldByRule(doc *Document, con core.ConnectionRef) bool {
	if doc.Masking == nil || documentPermissions(doc).sensitive(entryKey(con)) != SensitiveMark {
		return false
	}
	named := func(n string) bool { return n == "" || n == "*" || namesConnection(n, con) }
	return slices.ContainsFunc(doc.Masking.Locks, func(l Lock) bool { return named(l.Connection) && len(l.NeverPass) > 0 }) ||
		slices.ContainsFunc(doc.Masking.Rules, func(r DataRule) bool {
			a := screen.Action(r.Action)
			return named(r.Match.Connection) && a != screen.ActionKeep && a != screen.ActionFlag &&
				(r.Match.Item == screen.ItemAuthMail || r.Match.Detector != nil && slices.Contains(sensitiveKinds, r.Match.Detector.Name))
		})
}
