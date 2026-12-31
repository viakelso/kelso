package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// What host-list show prints can be applied again, and a file with a misspelt or missing field changes nothing: it would
// silently take apps from their product.
func TestHostList(t *testing.T) {
	h := newHost(t)
	h.join()
	const list = `{"products":[{"id":"planner","managing_app":"app_1","apps":["app_2"]}]}`
	h.ok(list, "host-list", "apply")
	shown := h.ok("", "host-list", "show")
	var got hostListJSON
	if err := json.Unmarshal([]byte(shown), &got); err != nil || len(got.Products) != 1 || got.Products[0].ID != "planner" ||
		got.Products[0].ManagingApp != "app_1" || len(got.Products[0].Apps) != 1 {
		t.Fatalf("%v: %s", err, shown)
	}
	if out := h.ok(shown, "host-list", "apply"); !strings.Contains(out, "unchanged") {
		t.Errorf("applying what was shown: %s", out)
	}
	for _, bad := range []string{`{}`, `{"products":[{"id":"planner","app":["app_2"]}]}`, `{"products":[{"id":"planner","apps":["other"]}]}`} {
		if _, _, code := h.cmd(bad, "host-list", "apply"); code == 0 {
			t.Errorf("applied %s", bad)
		}
	}
	if again := h.ok("", "host-list", "show"); again != shown {
		t.Errorf("a refused list changed it: %s", again)
	}
	h.ok(`{"products":[]}`, "host-list", "apply")
	if out := h.ok("", "host-list", "show"); strings.Contains(out, "planner") {
		t.Errorf("not emptied: %s", out)
	}
}
