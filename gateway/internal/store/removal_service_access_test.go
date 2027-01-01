package store_test

import "testing"

// A permanent deletion record accepts service counts, never account identities, and cannot be changed after the seal.
func TestRemovalServiceGuidanceRejectsPrivateFieldsAndSealedChanges(t *testing.T) {
	db, idn, _, fix, wsp := sealRace(t, false)
	in := fix.Ident("workspace_removals")
	call := `SELECT ` + fix.Ident("kelso_removal_services") + `($1, 1, $2)`
	for _, bad := range []string{
		`[{"service":"github","not_ended":1,"page":"","instructions":"Revoke it.","account":"alice"}]`,
		`[{"service":"github","not_ended":0,"page":"","instructions":"Revoke it."}]`,
		`[{"service":"github","not_ended":-1,"page":"","instructions":"Revoke it."}]`,
		`[{"service":"github","not_ended":1,"page":""}]`,
	} {
		if _, err := db.Admin.Exec(t.Context(), call, string(wsp), bad); err == nil {
			t.Fatalf("accepted invalid service guidance: %s", bad)
		}
	}
	good := `[{"service":"github","not_ended":1,"page":"https://github.com/settings/applications","instructions":"Revoke the app in GitHub settings."}]`
	_, err := db.Admin.Exec(t.Context(), call, string(wsp), good)
	must(t, err)
	if n := fix.Count(`SELECT count(*) FROM `+in+` WHERE workspace_id=$1 AND service_access=$2::jsonb`, string(wsp), good); n != 1 {
		t.Fatal("service guidance was not recorded")
	}
	must(t, idn.SealRemoval(t.Context(), wsp, 1))
	_, err = db.Admin.Exec(t.Context(), call, string(wsp), `[]`)
	must(t, err)
	if n := fix.Count(`SELECT count(*) FROM `+in+` WHERE workspace_id=$1 AND service_access=$2::jsonb`, string(wsp), good); n != 1 {
		t.Fatal("sealed service guidance changed")
	}
}
