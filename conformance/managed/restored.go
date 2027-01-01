package managed

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// RestoredIntent checks the product's removal ledger across a real database backup and restore. Save and restore stop
// the gateway for the physical copy; restore runs admin restored and restarts it with the apps still stopped.
func RestoredIntent(ctx context.Context, target Target, save, restore func() error, report func(string, time.Duration)) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	measure := func(label string) func() {
		began := time.Now()
		return func() {
			if report != nil {
				report(label, time.Since(began))
			}
		}
	}
	cases := []Case{{"the product repeats forgotten removals", func(r *run) {
		c := ceiling()
		c.WithoutGrace = true
		r.order(Order{Do: Start, App: r.App.ClientID})
		r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
		done := measure("creating both workspaces")
		deleted, kept := r.workspace(), r.workspace()
		done()
		userPath := "/" + kept + "/users/u1"
		userID := r.is(r.manage(get, userPath, nil), http.StatusOK).text("id")
		before := r.is(r.manage(get, "/"+deleted, nil), http.StatusOK).text("history")
		oldAccess := r.acting(kept, "u1")
		r.must(save(), "save both database sides")
		done = measure("ordering removals before restore")
		// These are the product's durable intentions, outside the gateway's backup.
		r.is(r.manage(del, "/"+deleted+"?grace=none", nil), http.StatusAccepted)
		waitDeleted := func(label string) {
			defer measure(label)()
			until := time.Now().Add(3 * time.Minute)
			for r.is(r.manage(get, "/"+deleted, nil), http.StatusOK).text("state") != "deleted" {
				r.check(time.Now().Before(until), "the ordered workspace did not finish deletion")
				r.pause()
			}
		}
		state := r.is(r.manage(get, "/"+deleted, nil), http.StatusOK).text("state")
		r.check(state == "deleting" || state == "deleted", "the product's deletion was not ordered before restore")
		r.is(r.manage(del, userPath, nil), http.StatusOK)
		r.refused(r.manage(get, userPath, nil), "user_unknown", "")
		issued := time.Now()
		management := r.is(r.token("management before restore", func() url.Values { return r.manageForm(r.App, r.App.Manage) }), http.StatusOK)
		seconds, _ := management.body["expires_in"].(float64)
		expires := issued.Add(time.Duration(seconds) * time.Second)
		done()
		r.must(restore(), "restore and finish the offline command")
		fresh := r.is(r.send("discovery after restore", "getDiscovery", get, r.url("/.well-known/kelso"), func(string) (http.Header, []byte) { return nil, nil }), http.StatusOK).text("history")
		r.check(fresh != "" && fresh != before, "a restored database kept its old history")
		r.refused(r.token("stopped after restore", func() url.Values { return r.manageForm(r.App, r.App.Manage) }), "app_stopped", "")
		r.order(Order{Do: Start, App: r.App.ClientID})
		r.check(time.Now().Before(expires), "the old management token expired before its restore cutoff could be tested")
		r.refused(r.api(management.text("access_token"), get, "/v1/managed-workspaces/"+kept, nil), "unauthenticated", "")
		r.refused(r.api(oldAccess, get, "/v1/connections", nil), "unauthenticated", "")
		// Only metadata and removal orders are sent until reconciliation has finished.
		back := r.is(r.manage(get, "/"+deleted, nil), http.StatusOK)
		r.check(back.text("state") == "active" && back.text("history") == fresh, "the backup did not bring the workspace back")
		backUser := r.is(r.manage(get, userPath, nil), http.StatusOK)
		r.check(backUser.text("id") == userID, "the backup did not bring the same removed user back")
		r.is(r.manage(get, "", nil), http.StatusOK)
		r.is(r.manage(del, "/"+deleted+"?grace=none", nil), http.StatusAccepted)
		r.is(r.manage(del, userPath, nil), http.StatusOK)
		waitDeleted("deletion after replay")
		r.refused(r.manage(get, userPath, nil), "user_unknown", "")
		r.refused(r.exchange(r.App, kept, "u1", "ops:read"), "user_unknown", "")
		r.is(r.exchange(r.App, kept, "u2", "ops:read"), http.StatusOK)
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}
