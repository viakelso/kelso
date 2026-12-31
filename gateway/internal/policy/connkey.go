package policy

import "viakelso.com/kelso/gateway/internal/core"

// How a policy document refers to a connection: by its id, everywhere. A name can be given to another connection, and what
// the document says must not move with it. Lookups by connection in this package go through entryKey or namesConnection.
// Whoever changes them also changes catalog.OpCategories, filesWideningReasons and taint's settings, which look
// connections up themselves.

// entryKey is the key of a connection's own entries: connections.<key>, permissions.services.<key>, trust.connections.<key>
// and modes.connections.<key>. The op index is keyed the same way: catalog.OpCategories fills it.
func entryKey(con core.ConnectionRef) string { return string(con.ID) }

// namesConnection reports whether id, of a rule's connection matcher, a data rule or a lock, refers to con.
func namesConnection(id string, con core.ConnectionRef) bool { return id != "" && id == string(con.ID) }

// names reports whether a matcher's set of connections has con.
func (s set) names(con core.ConnectionRef) bool { return s[string(con.ID)] }

// ref is c as the lookups take it.
func (c PersonalConnection) ref() core.ConnectionRef {
	return core.ConnectionRef{ID: c.ID, Label: c.Label, Connector: c.Connector, Env: c.Env, Scope: scopePersonal, Owner: c.Owner}
}

// key is entryKey of c.
func (c PersonalConnection) key() string { return entryKey(c.ref()) }
