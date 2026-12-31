package policy

import (
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
)

// How a policy document refers to a connection. Every lookup by connection goes through entryKey or namesConnection, so
// that what a document calls a connection is decided in one place.

// entryKey is the key of a connection's own entries: connections.<key> and permissions.services.<key>. The op index is
// keyed the same way.
func entryKey(con core.ConnectionRef) string { return con.Label }

// connectionNames are the names by which a rule's connection matcher, a data rule, a lock, a trust section or a mode may
// refer to con: its label and its id.
func connectionNames(con core.ConnectionRef) []string {
	return slices.DeleteFunc([]string{con.Label, string(con.ID)}, func(n string) bool { return n == "" })
}

// namesConnection reports whether name refers to con.
func namesConnection(name string, con core.ConnectionRef) bool {
	return name != "" && (name == con.Label || name == string(con.ID))
}

// names reports whether a matcher's set of connection names refers to con.
func (s set) names(con core.ConnectionRef) bool { return s[con.Label] || s[string(con.ID)] }

// ref is c as the lookups take it.
func (c PersonalConnection) ref() core.ConnectionRef {
	return core.ConnectionRef{ID: c.ID, Label: c.Label, Connector: c.Connector, Env: c.Env, Scope: scopePersonal, Owner: c.Owner}
}

// key is entryKey of c.
func (c PersonalConnection) key() string { return entryKey(c.ref()) }
