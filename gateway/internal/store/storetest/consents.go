package storetest

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/appuse"
)

// SetConsents stores for whom people agreed to a slot of a connection's credentials, as its broker would report it.
func SetConsents(t testing.TB, db *testkit.DB, workspace, connection, slot string, s appuse.Slot) {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Admin.Exec(t.Context(), `INSERT INTO credential_consents (workspace_id, connection_id, slot, consents) VALUES ($1, $2, $3, $4)
	  ON CONFLICT (workspace_id, connection_id, slot) DO UPDATE SET consents = excluded.consents`, workspace, connection, slot, b); err != nil {
		t.Fatal(err)
	}
}

// DropConsents makes it as if the connection's broker had said nothing.
func DropConsents(t testing.TB, db *testkit.DB, connection string) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `DELETE FROM credential_consents WHERE connection_id = $1`, connection); err != nil {
		t.Fatal(err)
	}
}

// Consents is a slot for the workspace's own programs, withdrawn or not, and for the product with the app.
func Consents(withdrawn bool, app string) appuse.Slot {
	return appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, Entries: []appuse.SlotEntry{
		{Workspace: true, Withdrawn: withdrawn}, {Apps: []string{app}}}}
}
