package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/accounts"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
)

// The home workspace's job counts, and the command shows the operator what is about to go before it goes. A job that isn't
// wired would leave the accounts for good, without a sign of it.
func TestAccountsNobodyCanReach(t *testing.T) {
	home, other, _ := newSides(t)
	fix := team.New(t, home.db)
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == accountsJob })]
	round := func() {
		t.Helper()
		if _, err := job.Run(t.Context(), home.cfg.Workspace); err != nil {
			t.Fatal(err)
		}
	}
	acc := fix.Account("a")
	if !job.Home {
		t.Error("each workspace has a round of it")
	}
	if out := cli(t, "admin", "unreachable-accounts"); !strings.Contains(out, "None.") {
		t.Errorf("before the first round of the home workspace:\n%s", out)
	}
	round()
	fix.Exec(`UPDATE ` + fix.Ident("unreachable_accounts") + ` SET waited = '20 days'`)
	out := cli(t, "admin", "unreachable-accounts")
	day := time.Now().UTC().Add(10 * 24 * time.Hour)
	if !strings.Contains(out, "1 candidates") || !strings.Contains(out, acc+"  not before "+day.Format("2006-01-02")) {
		t.Errorf("listed:\n%s\nwant %s on %s", out, acc, day.Format("2006-01-02"))
	}
	if out := cli(t, "admin", "unreachable-accounts", "--json"); !strings.Contains(out, `"removed_not_before"`) || !strings.Contains(out, acc) {
		t.Errorf("as JSON:\n%s", out)
	}
	fix.Exec(`UPDATE ` + fix.Ident("unreachable_accounts") + ` SET waited = '30 days'`)
	round()
	if fix.Count(`SELECT count(*) FROM `+fix.Ident("accounts")+` WHERE id = $1`, acc) != 0 {
		t.Error("the account is still there")
	}
	for _, s := range []*side{home, other} {
		if fix.Count(`SELECT count(*) FROM `+fix.Ident("accounts")+` WHERE id = $1`, s.account) != 1 {
			t.Errorf("the account of %s is gone", s.owner)
		}
	}
	if err := home.authn.DeliverAudit(context.WithoutCancel(t.Context())); err != nil {
		t.Fatal(err)
	}
	if fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2`, string(home.cfg.Workspace), accounts.EventRemoved) != 1 {
		t.Error("the removal isn't in the home workspace's log")
	}
}

func TestPrintUnreachable(t *testing.T) {
	var out bytes.Buffer
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if err := printUnreachable(&out, []waitingAccount{{Unreachable: store.Unreachable{Account: "acc_a", Since: at}, NotBefore: at.AddDate(0, 0, 30)}}, 3); err != nil ||
		!strings.Contains(out.String(), "3 candidates, the first removed not before 2027-01-13") || !strings.Contains(out.String(), "… and 2 more") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}
