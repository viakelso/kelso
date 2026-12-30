package storetest

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// ActorTokens counts the recorded actor tokens, in any workspace.
func ActorTokens(t testing.TB, db *testkit.DB) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM agent_actor_jtis`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ExpireActorTokens lets every recorded actor token be expired by the database's clock: one for 30 seconds, the others
// for 90.
func ExpireActorTokens(t testing.TB, db *testkit.DB) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE agent_actor_jtis SET expires_at = clock_timestamp() - v.age
		FROM (SELECT jti_hash, CASE row_number() OVER (ORDER BY jti_hash) WHEN 1 THEN interval '30 s' ELSE interval '90 s' END AS age
			FROM agent_actor_jtis) v WHERE v.jti_hash = agent_actor_jtis.jti_hash`); err != nil {
		t.Fatal(err)
	}
}
