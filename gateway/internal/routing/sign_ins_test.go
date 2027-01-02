package routing_test

import (
	"encoding/json"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
)

// A reconnect, a late report, and another gateway must not turn stale availability into permission to sign in.
func TestSignInOffersFollowTheBrokerRunAndReport(t *testing.T) {
	w := newWorld(t)
	brk, other := w.broker(), w.broker()
	state := routing.NewState(w.st.WithWorkspace, nil)
	run := func(brk core.BrokerID, id string) int64 {
		var n int64
		w.q(func(q *store.Queries) (err error) {
			n, err = q.BrokerRunNew(w.ctx, string(w.wsp), string(brk), id)
			return
		})
		return n
	}
	one := run(brk, "first")
	run(other, "other")
	offered := &brokerv1.SignInOffers{NewAccounts: "read_only", Offers: []*brokerv1.SignInOffer{{Connector: "github", Major: 1, App: "shared", Method: "oauth2"}}}
	report := func(brk core.BrokerID, run int64, number uint64, offers *brokerv1.SignInOffers) {
		t.Helper()
		_, err := sendReport(state, w.ctx, w.wsp, brk, run, &brokerv1.StateReport{Consents: &brokerv1.ConsentReport{Number: number, SignIns: offers}})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(known bool, count int) {
		t.Helper()
		// Read through a new query handle, as a second gateway would.
		w.q(func(q *store.Queries) error {
			rows, err := q.BrokerSignInOffers(w.ctx, string(w.wsp), string(brk))
			if err != nil {
				return err
			}
			gotKnown := len(rows) == 1 && len(rows[0]) > 0
			if gotKnown != known {
				t.Fatalf("known = %v, want %v", gotKnown, known)
			}
			if gotKnown {
				var snap struct {
					Offers      []json.RawMessage `json:"offers"`
					NewAccounts string            `json:"newAccounts"`
				}
				if err := json.Unmarshal(rows[0], &snap); err != nil {
					return err
				}
				if (snap.NewAccounts == "read_only") != (count > 0) {
					t.Fatalf("new accounts = %q with %d offers", snap.NewAccounts, count)
				}
				if len(snap.Offers) != count {
					t.Fatalf("offers = %d, want %d", len(snap.Offers), count)
				}
			}
			return nil
		})
	}
	check(false, 0)
	report(brk, one, 2, offered)
	check(true, 1)
	report(brk, one, 1, &brokerv1.SignInOffers{})
	check(true, 1)
	report(other, 1, 99, &brokerv1.SignInOffers{})
	check(true, 1)
	report(brk, one, 3, &brokerv1.SignInOffers{})
	check(true, 0)
	report(brk, one, 4, nil)
	check(false, 0)
	report(brk, one, 5, offered)
	check(true, 1)
	two := run(brk, "second")
	check(false, 0)
	report(brk, one, 6, offered)
	check(false, 0)
	report(brk, two, 1, &brokerv1.SignInOffers{})
	check(true, 0)
	report(brk, one, 99, offered)
	check(true, 0)
}
