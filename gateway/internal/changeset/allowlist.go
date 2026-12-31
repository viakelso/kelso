// Package changeset keeps agent-driven setup (30 Agent-driven setup): change sets an
// agent with admin:propose proposes and the owner confirms with one touch, and setup mode, in which one named agent
// makes admin changes directly for a short time. It holds the allowlist of admin routes either may reach, the diff
// and digest of a set, and the records; the API (gateway/internal/httpapi) applies items through its own handlers.
package changeset

import (
	"slices"
	"strings"
)

// Item kinds: what an item changes, for its diff and its undo.
const (
	KindPolicy            = "policy"            // store a policy version (and, in a change set, activate it)
	KindPolicyActivate    = "policy_activate"   // activate a version (a rollback included)
	KindPermissions       = "permissions"       // replace the permission settings
	KindConnectionCreate  = "connection_create" // create or adopt a connection
	KindConnection        = "connection"        // change a connection: rename, narrow its ceiling, disable it
	KindWorkspaceSettings = "workspace_settings"
	KindBrokerGroup       = "broker_group"
	KindJoinToken         = "join_token"
	KindWatch             = "watch"
)

// Undo kinds: how an applied item is undone.
const (
	UndoPolicy            = "policy"             // the version active before the set is activated again
	UndoDisableConnection = "disable_connection" // the connection the item made is disabled
	UndoRevokeJoinToken   = "revoke_join_token"  // #nosec G101 -- the name of an undo kind, not a credential
	// The connection gets its label from before the rename back (Item.Prior). A rename moves the policy to the new
	// label, so it is undone with the policy: undoing either undoes both, and the connection never stays under a
	// label the active policy has no entry for.
	UndoRenameBack = "rename_back"
	UndoManual     = "manual" // listed for the person
)

// Entry is an allowlisted admin route.
type Entry struct {
	Route string // the route as the API's router names it: "POST /v1/admin/policies/{version}/activate"
	Kind  string
	Undo  string
	// IfMatch: the route takes the active policy's ETag as If-Match; an item is sent with the set's base, or the
	// ETag the set's own previous item left, so a policy changed beside the set fails the item.
	IfMatch bool
	// Refused names body fields an item may not carry: a sealed credential or an owner's confirmation is made by
	// the person in their own browser, a follow-up of the set, never an item the touch covers.
	Refused []string
}

// allowlist is the admin routes a change set or setup mode may reach (30 A proposed change set): policy versions,
// the permission settings, connections and their settings, the workspace settings, broker groups and join tokens,
// and watches. Trust and tier-2 classification are sections of the policy document. It is code, not data: nothing
// here mints or widens a token, an agent login, a device, an app consent, a passkey or a member, decides an
// approval, or reaches change sets or setup mode themselves (30 Never in setup).
var allowlist = []Entry{
	{Route: "POST /v1/admin/policies", Kind: KindPolicy, Undo: UndoPolicy},
	{Route: "POST /v1/admin/policies/{version}/activate", Kind: KindPolicyActivate, Undo: UndoPolicy, IfMatch: true},
	{Route: "PUT /v1/admin/permissions", Kind: KindPermissions, Undo: UndoPolicy, IfMatch: true},
	{Route: "POST /v1/admin/connections", Kind: KindConnectionCreate, Undo: UndoDisableConnection,
		Refused: []string{"credential", "confirmation"}},
	{Route: "POST /v1/admin/connections/{connection}/adopt", Kind: KindConnectionCreate, Undo: UndoDisableConnection},
	{Route: "POST /v1/admin/connections/{connection}/rename", Kind: KindConnection, Undo: UndoRenameBack},
	{Route: "POST /v1/admin/connections/{connection}/ceiling", Kind: KindConnection, Undo: UndoManual},
	{Route: "POST /v1/admin/connections/{connection}/disable", Kind: KindConnection, Undo: UndoManual},
	{Route: "POST /v1/admin/workspace-settings", Kind: KindWorkspaceSettings, Undo: UndoManual},
	{Route: "POST /v1/admin/broker-groups", Kind: KindBrokerGroup, Undo: UndoManual},
	{Route: "POST /v1/admin/broker-groups/{group}/settings", Kind: KindBrokerGroup, Undo: UndoManual},
	{Route: "POST /v1/admin/broker-groups/{group}/join-tokens", Kind: KindJoinToken, Undo: UndoRevokeJoinToken},
	{Route: "POST /v1/watches", Kind: KindWatch, Undo: UndoManual},
	{Route: "PATCH /v1/watches/{watch}", Kind: KindWatch, Undo: UndoManual},
	{Route: "DELETE /v1/watches/{watch}", Kind: KindWatch, Undo: UndoManual},
	{Route: "POST /v1/watches/{watch}/pause", Kind: KindWatch, Undo: UndoManual},
	{Route: "POST /v1/watches/{watch}/resume", Kind: KindWatch, Undo: UndoManual},
}

// reads are the routes setup mode also runs as the person who opened it: what the allowlisted changes are built on
// and checked with (the policy's versions, its check, coverage and draft rule, the permission settings and their
// preview, the workspace settings and the broker groups), so the mode's agent runs the admin commands it would run
// without the mode. None of them changes anything: none is logged in the mode's set, and a change set never carries
// one (an item is a change, on the allowlist). The replay of recent decisions against a draft (POST /v1/policy/test)
// is not one of them: it answers from every principal's audited decisions in the workspace, and today no agent reads
// the workspace log (12 API), whatever draft it sends; `kelso policy apply` skips it in the mode.
var reads = []string{
	"GET /v1/admin/policies", "GET /v1/admin/policies/active", "GET /v1/admin/policies/{version}",
	"POST /v1/admin/policies/check", "POST /v1/admin/policies/coverage", "POST /v1/admin/policies/draft-rule",
	"GET /v1/admin/permissions", "POST /v1/admin/permissions/preview",
	"GET /v1/admin/workspace-settings", "GET /v1/admin/broker-groups",
}

// Readable reports whether setup mode runs a route as a read (see reads).
func Readable(route string) bool { return slices.Contains(reads, route) }

// Allowed returns the allowlist entry of a route ("METHOD /path/{param}").
func Allowed(route string) (Entry, bool) {
	i := slices.IndexFunc(allowlist, func(e Entry) bool { return e.Route == route })
	if i < 0 {
		return Entry{}, false
	}
	return allowlist[i], true
}

// Routes lists the allowlisted routes.
func Routes() []string {
	out := make([]string, len(allowlist))
	for i, e := range allowlist {
		out[i] = e.Route
	}
	return out
}

// MethodOf is the method of a route.
func MethodOf(route string) string {
	m, _, _ := strings.Cut(route, " ")
	return m
}
