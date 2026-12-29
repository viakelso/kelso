package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The management commands (27 Broker management modes and locks) set the mode and the locks on the host, with or
// without the running broker; the connection list shows the locks, and a reset recovers an unreadable object.
func TestManagementCommands(t *testing.T) {
	h := newHost(t)
	h.join()
	show := func() manageJSON {
		t.Helper()
		var m manageJSON
		if err := json.Unmarshal([]byte(h.ok("", "manage", "show")), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := show(); m.Mode != brokerlocal.ModeRemote || len(m.Locks) != 0 || m.Allows == "" {
		t.Fatalf("default: %+v", m)
	}
	if _, _, code := h.cmd("", "manage", "set", "remote-confirmed"); code != 2 {
		t.Fatalf("an unknown mode: exit %d", code)
	}
	if out := h.ok("", "manage", "set", "local"); !strings.Contains(out, "re-authorise") {
		t.Fatalf("set local: %s", out)
	}
	if out := h.ok("", "manage", "set", "local"); !strings.Contains(out, "already local") {
		t.Fatalf("set local again: %s", out)
	}
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := h.cmd("", "lock", "set", "con_missing", "--full"); code != 1 || !strings.Contains(errs, "unknown connection") {
		t.Fatalf("lock of an unknown connection: %d %s", code, errs)
	}
	if _, _, code := h.cmd("", "lock", "set", rec.ID); code != 2 {
		t.Fatalf("lock without a maximum: exit %d", code)
	}
	if _, _, code := h.cmd("", "lock", "set", "--full"); code != 2 {
		t.Fatalf("lock without a connection: exit %d", code)
	}
	if out := h.ok("", "lock", "set", rec.ID, "--access", "read"); !strings.Contains(out, "is locked: at most access read") {
		t.Fatalf("lock: %s", out)
	}
	m := show()
	if m.Mode != brokerlocal.ModeLocal || len(m.Locks) != 1 || m.Locks[0].ID != rec.ID || m.Locks[0].Connector != "github" ||
		m.Locks[0].Full || m.Locks[0].Max.Access != brokerlocal.AccessRead || m.Locks[0].Max.Raw != brokerlocal.TierAllow {
		t.Fatalf("after lock: %+v", m)
	}
	var list []recordJSON
	if err := json.Unmarshal([]byte(h.ok("", "connection", "list")), &list); err != nil || len(list) != 1 ||
		list[0].Lock != "max" || list[0].Ceiling.Access != brokerlocal.AccessRead {
		t.Fatalf("list: %+v %v", list, err)
	}
	// The host too stays within the lock until it clears it.
	if _, errs, code := h.cmd(wideCeiling, "ceiling", "apply", "--connection", rec.ID); code != 1 ||
		!strings.Contains(errs, "lock clear "+rec.ID) {
		t.Fatalf("ceiling apply above the lock: %d %s", code, errs)
	}
	h.ok("", "lock", "set", rec.ID, "--frozen", "--full")
	if err := json.Unmarshal([]byte(h.ok("", "connection", "list")), &list); err != nil || list[0].Lock != "full" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if out := h.ok("", "state", "log"); !strings.Contains(out, brokerlocal.ManagementID) {
		t.Fatalf("the change log has no management entry:\n%s", out)
	}
	if out := h.ok("", "lock", "clear", rec.ID); !strings.Contains(out, "unlocked") {
		t.Fatalf("clear: %s", out)
	}
	h.ok(wideCeiling, "ceiling", "apply", "--connection", rec.ID)
	h.ok("", "lock", "set", rec.ID, "--full")
	h.ok("", "connection", "delete", "--connection", rec.ID)
	if m := show(); len(m.Locks) != 0 {
		t.Fatalf("a deleted connection stayed locked: %+v", m)
	}

	// An unreadable object: show and set say how to reset, the list still works, and the reset recovers.
	h.corruptManagement()
	if _, errs, code := h.cmd("", "manage", "show"); code != 1 || !strings.Contains(errs, "manage reset --mode") {
		t.Fatalf("show of an unreadable object: %d %s", code, errs)
	}
	if _, errs, code := h.cmd("", "manage", "set", "remote"); code != 1 || !strings.Contains(errs, "manage reset --mode") {
		t.Fatalf("set on an unreadable object: %d %s", code, errs)
	}
	h.ok("", "connection", "list")
	if _, _, code := h.cmd("", "manage", "reset"); code != 2 {
		t.Fatalf("reset without a mode: exit %d", code)
	}
	if out := h.ok("", "manage", "reset", "--mode", "confirmed"); !strings.Contains(out, "mode confirmed, no locks") {
		t.Fatalf("reset: %s", out)
	}
	if m := show(); m.Mode != brokerlocal.ModeConfirmed {
		t.Fatalf("after reset: %+v", m)
	}
}

// corruptManagement stores a management object of a newer version, which this broker can't decode.
func (h *host) corruptManagement() {
	h.t.Helper()
	a, err := openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		h.t.Fatal(err)
	}
	defer a.close()
	if err := a.st.Update(func(tx *store.Tx) error {
		return tx.PutMeta("management", []byte{0xa1, 0x61, 0x76, 0x02}) // {"v": 2}
	}); err != nil {
		h.t.Fatal(err)
	}
}
