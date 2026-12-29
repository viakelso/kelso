package brokerlocal_test

import (
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

func readCeiling() brokerlocal.Ceiling {
	return brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: "deny", MCP: "deny",
		Rate: brokerlocal.Rate{RPS: 5, Burst: 10, Concurrency: 4}}
}

// The management object (27 Broker management modes and locks) round-trips, refuses invalid modes, ids and lock
// ceilings, and decides credential changes: a full lock refuses them, local mode allows only re-authorising a
// pinned account.
func TestManagement(t *testing.T) {
	m := brokerlocal.Management{V: 1, Mode: brokerlocal.ModeConfirmed, Locks: map[string]brokerlocal.Lock{
		"con_b": {Max: readCeiling(), Full: true}, "con_a": {Max: readCeiling()}}}
	b, err := brokerlocal.MarshalManagement(m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := brokerlocal.DecodeManagement(b)
	if err != nil || got.Mode != m.Mode || len(got.Locks) != 2 || !got.Locks["con_b"].Full || got.Locks["con_a"].Full {
		t.Fatalf("round trip %+v %v", got, err)
	}
	if ids := got.LockedIDs(); len(ids) != 2 || ids[0] != "con_a" {
		t.Fatalf("locked ids %v", ids)
	}
	if _, ok := got.Lock("con_c"); ok {
		t.Fatal("con_c locked")
	}
	d := brokerlocal.DefaultManagement()
	if _, err := brokerlocal.MarshalManagement(d); err != nil || d.Mode != brokerlocal.ModeRemote {
		t.Fatalf("default %+v: %v", d, err)
	}
	badCeiling := readCeiling()
	badCeiling.Access = "admin"
	for name, bad := range map[string]brokerlocal.Management{
		"version": {V: 2, Mode: brokerlocal.ModeRemote},
		"mode":    {V: 1, Mode: "remote-confirmed"},
		"id":      {V: 1, Mode: brokerlocal.ModeLocal, Locks: map[string]brokerlocal.Lock{"usr_a": {Max: readCeiling()}}},
		"ceiling": {V: 1, Mode: brokerlocal.ModeLocal, Locks: map[string]brokerlocal.Lock{"con_a": {Max: badCeiling}}},
	} {
		if _, err := brokerlocal.MarshalManagement(bad); err == nil {
			t.Errorf("%s: accepted %+v", name, bad)
		}
	}
	if _, err := brokerlocal.DecodeManagement(append(b, 0)); err == nil {
		t.Error("trailing bytes accepted")
	}
	d1, _ := brokerlocal.ManagementDigest(m)
	d2, _ := brokerlocal.ManagementDigest(d)
	if len(d1) != 32 || string(d1) == string(d2) {
		t.Error("digests")
	}

	// Within a read-only lock: a read ceiling, not a read_write one.
	l := brokerlocal.Lock{Max: readCeiling()}
	if ok, _ := brokerlocal.WithinLock(l, readCeiling()); !ok {
		t.Error("the lock's own ceiling is outside it")
	}
	rw := readCeiling()
	rw.Access = "read_write"
	if ok, why := brokerlocal.WithinLock(l, rw); ok || why == "" {
		t.Errorf("read_write within a read-only lock (%q)", why)
	}

	for _, c := range []struct {
		m            brokerlocal.Management
		con, account string
		pinChecked   bool
		code         string
	}{
		{d, "con_a", "", true, ""},
		{d, "con_a", "", false, ""},
		{brokerlocal.Management{V: 1, Mode: brokerlocal.ModeConfirmed}, "con_a", "", false, ""},
		{brokerlocal.Management{V: 1, Mode: brokerlocal.ModeLocal}, "con_a", "", true, brokerlocal.CodeModeLocal},
		{brokerlocal.Management{V: 1, Mode: brokerlocal.ModeLocal}, "con_a", "1001", true, ""}, // re-authorising the pinned account
		// A slot the pin doesn't hold (the OAuth app's, a socket stream's) stays the host's.
		{brokerlocal.Management{V: 1, Mode: brokerlocal.ModeLocal}, "con_a", "1001", false, brokerlocal.CodeModeLocal},
		{m, "con_a", "", false, ""},                               // a ceiling lock leaves the credential
		{m, "con_b", "1001", true, brokerlocal.CodeCeilingLocked}, // a full lock doesn't
		{m, "con_b", "1001", false, brokerlocal.CodeCeilingLocked},
	} {
		if code, _ := c.m.RemoteCredential(c.con, c.account, c.pinChecked); code != c.code {
			t.Errorf("%s %s account %q pin-checked %v: %q, want %q", c.m.Mode, c.con, c.account, c.pinChecked, code, c.code)
		}
	}
}
