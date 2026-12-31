package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// TestApproveBrokerApprovesOnlyTheNamedOne: the host's approval is for one broker, named by its id and proven by its
// SAS. A wrong SAS, another waiting broker's SAS (somebody joined with a stolen token), another group, an assurance
// below the group's, and a revoked broker are refused, and nothing is approved then. The approval is an audit entry
// that says it came from the host; approving the same broker again changes nothing.
func TestApproveBrokerApprovesOnlyTheNamedOne(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	initJSON(t, "--origin", "https://gw.test")
	fx := team.New(t, db)
	wsp, _ := fx.Scalar(`SELECT workspace_id FROM workspaces`).(string)
	group := func(name, assurance string) string {
		id := team.NewID("bgr_")
		fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name, required_assurance) VALUES ($1, $2, $3, $4)`, wsp, id, name, assurance)
		return id
	}
	broker := func(groupID, status, sas string) string {
		id := team.NewID("brk_")
		fx.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
			VALUES ($1, $2, $3, '\x01', '\x02', '\x03', $4, $5, $6)`, wsp, id, groupID, status, sas, team.NewID("join_"))
		return id
	}
	def, _ := fx.Scalar(`SELECT id FROM broker_groups WHERE name = 'default'`).(string)
	other := group("other", "none")
	own, stranger := broker(def, "pending", "apple-banana-cherry"), broker(def, "pending", "stone-river-cloud")
	elsewhere, revoked := broker(other, "pending", "one-two-three"), broker(def, "revoked", "four-five-six")

	try := func(id, sas string) (string, error) {
		var out, errb bytes.Buffer
		err := run(context.Background(), []string{"admin", "approve-broker", "--broker", id, "--sas", sas}, &out, &errb)
		return out.String(), err
	}
	active := func() int { return fx.Count(`SELECT count(*) FROM brokers WHERE status = 'active'`) }
	for name, c := range map[string][2]string{
		"a wrong SAS":                {own, "apple-banana-stone"},
		"another waiting broker's":   {own, "stone-river-cloud"},
		"another broker with my SAS": {stranger, "apple-banana-cherry"},
		"no SAS":                     {own, ""},
		"no broker":                  {"", "apple-banana-cherry"},
		"an unknown broker":          {team.NewID("brk_"), "apple-banana-cherry"},
		"another group":              {elsewhere, "one-two-three"},
		"revoked":                    {revoked, "four-five-six"},
	} {
		if out, err := try(c[0], c[1]); err == nil || active() != 0 {
			t.Fatalf("%s: approved (%v, %d active)\n%s", name, err, active(), out)
		}
	}
	fx.Exec(`UPDATE broker_groups SET required_assurance = 'platform-attested' WHERE id = $1`, def)
	if _, err := try(own, "apple-banana-cherry"); err == nil || !strings.Contains(err.Error(), "assurance") || active() != 0 {
		t.Fatalf("below the group's assurance: %v", err)
	}
	fx.Exec(`UPDATE broker_groups SET required_assurance = 'none' WHERE id = $1`, def)

	if out, err := try(own, "apple-banana-cherry"); err != nil || !strings.Contains(out, "Approved broker "+own) {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	if fx.Count(`SELECT count(*) FROM brokers WHERE status = 'active' AND id = $1`, own) != 1 || active() != 1 {
		t.Fatal("not exactly the named broker is active")
	}
	if out, err := try(own, "apple-banana-cherry"); err != nil || !strings.Contains(out, "approved already") {
		t.Fatalf("again: %v\n%s", err, out)
	}
	if _, err := try(own, "stone-river-cloud"); err == nil {
		t.Fatal("an approved broker with a wrong SAS")
	}
	if n := fx.Count(`SELECT count(*) FROM audit_entries WHERE entry->>'event' = 'broker.approved' AND convert_from(content, 'UTF8')::jsonb->>'via' = 'host'`); n != 1 {
		t.Fatalf("%d audit entries of the approval, want 1", n)
	}
}

// TestApproveBrokerApprovedMeanwhile: somebody approves the same broker on the page while the host command waits for the
// broker's row. The command finds it approved and succeeds, without an entry of its own: an error would stop the installer
// although nothing is wrong. A broker revoked meanwhile is still refused.
func TestApproveBrokerApprovedMeanwhile(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	initJSON(t, "--origin", "https://gw.test")
	fx := team.New(t, db)
	ctx := context.Background()
	for _, status := range []string{"active", "revoked"} {
		id := team.NewID("brk_")
		fx.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
			SELECT workspace_id, $1, id, '\x01', '\x02', '\x03', 'pending', 'apple-banana-cherry', $2 FROM broker_groups WHERE name = 'default'`,
			id, team.NewID("join_"))
		commit := storetest.ChangeBrokerStatus(t, db, id, status)
		var out, errb bytes.Buffer
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, []string{"admin", "approve-broker", "--broker", id, "--sas", "apple-banana-cherry"}, &out, &errb)
		}()
		for deadline := time.Now().Add(30 * time.Second); !storetest.WaitsForLock(t, db); {
			select {
			case err := <-done:
				t.Fatalf("%s: the command didn't wait for the row: %v\n%s", status, err, out.String())
			case <-time.After(20 * time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatal("the command never waited for the broker's row")
			}
		}
		commit()
		err := <-done
		if status == "active" && (err != nil || !strings.Contains(out.String(), "approved already")) || status == "revoked" && err == nil {
			t.Fatalf("%s meanwhile: %v\n%s", status, err, out.String())
		}
	}
	if n := fx.Count(`SELECT count(*) FROM audit_entries WHERE entry->>'event' = 'broker.approved'`); n != 0 {
		t.Fatalf("%d approvals logged by a command that approved nothing", n)
	}
}
