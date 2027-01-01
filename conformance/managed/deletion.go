package managed

import (
	"context"
	"net/http"
	"time"
)

// Deletion drives a real workspace from its app's order through the permanent record. Connect installs a service
// access through the broker host, and ordered may interrupt either process after the order is durable.
func Deletion(ctx context.Context, target Target, connect func(string) error, ordered func() error, ended, notEnded, unknown int) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	cases := []Case{{"service access at workspace deletion", func(r *run) {
		c := ceiling()
		c.WithoutGrace = true
		r.order(Order{Do: Start, App: r.App.ClientID})
		r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
		ws := r.workspace()
		r.must(connect(ws), "connect the service")
		r.is(r.manage(http.MethodDelete, "/"+ws+"?grace=none", nil), http.StatusAccepted)
		if ordered != nil {
			r.must(ordered(), "interrupt after the order")
		}
		until := time.Now().Add(3 * time.Minute)
		var a answer
		for {
			a = r.is(r.manage(http.MethodGet, "/"+ws, nil), http.StatusOK)
			if a.text("state") == "deleted" {
				break
			}
			r.check(time.Now().Before(until), "workspace deletion stood still")
			r.pause()
		}
		r.check(a.text("credentials") == "destroyed" && a.text("credentials_destroyed_at") != "", "store destruction was not confirmed")
		items, ok := a.body["service_access"].([]any)
		r.check(ok && len(items) == 1, "the record has no service inventory")
		item, _ := items[0].(map[string]any)
		r.check(item["service"] == "github" && item["ended"] == float64(ended) && item["not_ended"] == float64(notEnded) && item["not_known"] == float64(unknown), "incorrect service counts in permanent record: %v", item)
		r.check(item["page"] != "" && item["instructions"] != "", "manual guidance is absent")
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}
