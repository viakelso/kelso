package storetest

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// AddConnection adds an active GitHub connection and returns its id: owner's personal one, or a shared one without an owner.
func AddConnection(t testing.TB, db *testkit.DB, wsp, label, owner string) string {
	return addConnection(t, db, wsp, label, owner, "active")
}

// AddPendingConnection adds a proposal whose account has not been accepted yet.
func AddPendingConnection(t testing.TB, db *testkit.DB, wsp, label, owner string) string {
	return addConnection(t, db, wsp, label, owner, "pending")
}

func addConnection(t testing.TB, db *testkit.DB, wsp, label, owner, status string) string {
	t.Helper()
	id, group := ids.New(ids.PrefixConnection), "bgr_"+strings.Repeat("t", 26)
	exec(t, db, `INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'connections of a test') ON CONFLICT DO NOTHING`, wsp, group)
	exec(t, db, `INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, $3, 'github', 1, $4, $6, 'tunnel', CASE WHEN $5 = '' THEN 'shared' ELSE 'personal' END, nullif($5, ''))`,
		wsp, id, label, group, owner, status)
	return id
}

// RelabelConnection renames a connection.
func RelabelConnection(t testing.TB, db *testkit.DB, id, label string) {
	t.Helper()
	exec(t, db, `UPDATE connections SET label = $2 WHERE id = $1`, id, label)
}

// DisableConnection stops a connection as its owner or an admin does.
func DisableConnection(t testing.TB, db *testkit.DB, id string) {
	t.Helper()
	exec(t, db, `UPDATE connections SET status = 'disabled' WHERE id = $1`, id)
}

// RemoveConnection leaves a connection as removing it does: its row stays and keeps the label.
func RemoveConnection(t testing.TB, db *testkit.DB, id string) {
	t.Helper()
	exec(t, db, `UPDATE connections SET status = 'removed' WHERE id = $1`, id)
}

// AddConnectionMember lists a member of a shared connection: a user, or a role by its name. From the first one on, nobody
// else can use the connection.
func AddConnectionMember(t testing.TB, db *testkit.DB, wsp, connection, user, role string) {
	t.Helper()
	exec(t, db, `INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, role_id, access)
		VALUES ($1, $2, $3, nullif($4, ''), (SELECT id FROM roles WHERE workspace_id = $1 AND name = nullif($5, '')), 'read')`,
		wsp, ids.New(ids.PrefixMember), connection, user, role)
}

// LimitFamily gives a family's limit these connections, as they are stored.
func LimitFamily(t testing.TB, db *testkit.DB, family string, connections ...string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET reach = 'fixed', constraints = jsonb_set(constraints, '{connections}', to_jsonb($2::text[])) WHERE id = $1`, family, connections)
}

// ToWorkspace makes a person's agent one of the workspace, with everything that it holds. It has every shared connection, or only
// these.
func ToWorkspace(t testing.TB, db *testkit.DB, agent string, every bool, connections ...string) {
	t.Helper()
	exec(t, db, `UPDATE agents SET owner_user_id = NULL, parent_id = workspace_id, every_shared = $2 WHERE id = $1`, agent, every)
	exec(t, db, `UPDATE token_families SET root_principal_id = principal_id WHERE principal_id = $1`, agent)
	exec(t, db, `UPDATE work_sessions SET root_principal_id = $1 WHERE creator_principal_id = $1 OR id IN
		(SELECT wsid FROM token_families WHERE principal_id = $1)`, agent)
	for _, c := range connections {
		exec(t, db, `INSERT INTO agent_connections (workspace_id, agent_id, connection_id) SELECT workspace_id, id, $2 FROM agents WHERE id = $1`, agent, c)
	}
}

// AgentOwner is the person an agent belongs to, empty for one of the workspace, and who made it.
func AgentOwner(t testing.TB, db *testkit.DB, agent string) (owner, parent string) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT coalesce(owner_user_id, ''), parent_id FROM agents WHERE id = $1`, agent).Scan(&owner, &parent); err != nil {
		t.Fatal(err)
	}
	return owner, parent
}

// SetScopes gives the accesses of a holder these scopes, whatever its person may hold.
func SetScopes(t testing.TB, db *testkit.DB, holder string, scopes []string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET scopes = $2 WHERE principal_id = $1`, holder, scopes)
}
