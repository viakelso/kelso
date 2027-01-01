package main

import (
	"encoding/json"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
)

// What host-list show prints can be applied again, and a file with a misspelt or missing field changes nothing: it would
// silently take apps from their product.
func TestHostList(t *testing.T) {
	h := newHost(t)
	h.join()
	const list = `{"hosted":true,"products":[{"id":"planner","managing_app":"app_1","apps":["app_2"]}],
		"own_apps":[{"service":"slack","use":"history","rests_on":"their answer"}]}`
	if out := h.ok(list, "host-list", "apply"); !strings.Contains(out, "This broker is hosted.") {
		t.Errorf("applied: %s", out)
	}
	shown := h.ok("", "host-list", "show")
	var got hostListJSON
	if err := json.Unmarshal([]byte(shown), &got); err != nil || !got.Hosted || len(got.Products) != 1 || got.Products[0].ID != "planner" ||
		got.Products[0].ManagingApp != "app_1" || len(got.Products[0].Apps) != 1 ||
		len(got.OwnApps) != 1 || got.OwnApps[0] != (ownAppJSON{"slack", "history", "their answer"}) {
		t.Fatalf("%v: %s", err, shown)
	}
	if out := h.ok(shown, "host-list", "apply"); !strings.Contains(out, "unchanged") {
		t.Errorf("applying what was shown: %s", out)
	}
	for _, bad := range []string{`{}`, `{"products":[{"id":"planner","app":["app_2"]}]}`, `{"products":[{"id":"planner","apps":["other"]}]}`,
		`{"products":[],"own_apps":[{"service":"slack","use":"history"}]}`,
		`{"products":[]} {"products":[]}`, `{"products":[]}]]`, `{"products":[]}` + strings.Repeat(" ", maxJSONInput)} {
		if _, _, code := h.cmd(bad, "host-list", "apply"); code == 0 {
			t.Errorf("applied %s", bad)
		}
	}
	if again := h.ok("", "host-list", "show"); again != shown {
		t.Errorf("a refused list changed it: %s", again)
	}
	if out := h.ok(`{"products":[]}`, "host-list", "apply"); !strings.Contains(out, "This broker is standalone.") {
		t.Errorf("a list that leaves the mode out doesn't say what it did: %s", out)
	}
	if out := h.ok("", "host-list", "show"); strings.Contains(out, "planner") {
		t.Errorf("not emptied: %s", out)
	}
}

// The gateway has no setting of its own, so a running broker tells it at once.
func TestHostedReachesTheGateway(t *testing.T) {
	h := newHost(t)
	h.join()
	_, s := h.run()
	next := func(mode string) {
		t.Helper()
		s.Next(t, func(f *brokerv1.BrokerFrame) bool {
			return f.GetState() != nil && f.GetState().GetInstallMode() == mode
		})
	}
	next("standalone")
	h.ok(`{"hosted":true,"products":[]}`, "host-list", "apply")
	next("hosted")
}

// The operator reads which product the change concerns, how many sign-ins, and what to do instead.
func TestLostText(t *testing.T) {
	got := lostText([]state.LostApps{{Product: "planner", Apps: []string{"app_1", "app_2"}, SignIns: 3}}, 2, nil)
	for _, want := range []string{"app_1, app_2", "planner", "3 stored", "keep its id", "2 stored credential(s) don't open"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	got = lostText([]state.LostApps{{Product: "planner", Apps: []string{"app_1"}, Withdrawn: 2}}, 0, nil)
	if !strings.Contains(got, "withdrawn for 2") || !strings.Contains(got, "consent list") || strings.Contains(got, "sign-in(s)") {
		t.Errorf("a withdrawal that stops holding: %s", got)
	}
	if got := lostText(nil, 0, nil); got != "" {
		t.Errorf("a warning about nothing: %s", got)
	}
}
