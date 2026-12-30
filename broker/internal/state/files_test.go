package state_test

import (
	"context"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A gateway before file support refuses records with file fields, so the local operator can put them into a record or
// the settings only while the gateway of the current session announces Welcome.file_protocol.
func TestLocalFileFieldsNeedAFilesGateway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := uint64(1 << 20)
	files := wide()
	files.Files, files.MaxFileBytes = brokerlocal.TierRead, &n
	upgrade := func(name string, err error) {
		t.Helper()
		if state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
			t.Fatalf("%s before the gateway announced file support: %v", name, err)
		}
	}
	// Nothing announced yet (no Welcome in this run): file fields are refused, everything else works.
	_, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(files)})
	upgrade("add", err)
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: ptr(files)})
	upgrade("ceiling apply", err)
	set, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	withFiles := set
	withFiles.CreationCap.Files = brokerlocal.TierRead
	upgrade("settings apply", e.st.LocalApplySettings(ctx, withFiles))
	// A pre-files gateway announces 0.
	e.st.SetGatewayFileProtocol(0)
	_, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: ptr(files)})
	upgrade("ceiling apply under a pre-files gateway", err)

	// A gateway with file support announces file_protocol 1.
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	got, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: ptr(files)})
	if err != nil || !brokerlocal.FilesAllowRead(got.Ceiling) {
		t.Fatalf("ceiling apply under a gateway with file support: %+v %v", got.Ceiling, err)
	}
	if err := e.st.LocalApplySettings(ctx, withFiles); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(files)}); err != nil {
		t.Fatal(err)
	}
	// Back on a pre-files gateway, a change that widens is refused, whether it keeps the file fields or drops them. One
	// that only narrows: TestLocalNarrowingNeedsNoFilesGateway.
	e.st.SetGatewayFileProtocol(0)
	more := files
	more.MaxFileBytes = ptr(uint64(2 << 20))
	_, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: &more})
	upgrade("an edit that keeps file fields", err)
	_, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: ptr(wide())})
	upgrade("an edit that drops the size limit", err)
}

// What only takes away works on the broker's host at any time, also for a connection with file limits while the broker is
// stopped or its gateway is from before file support: nothing is announced then. A change that also widens is refused.
func TestLocalNarrowingNeedsNoFilesGateway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	files := wide()
	files.Files, files.MaxFileBytes = brokerlocal.TierRead, ptr(uint64(1<<20))
	files.FileHosts = []brokerlocal.FenceEntry{{Scheme: "https", Host: "cdn.example.com", PathPrefix: "/"}}
	with := func(change func(*brokerlocal.Ceiling)) *brokerlocal.Ceiling {
		c := files
		change(&c)
		return &c
	}
	addWith := func(t *testing.T, c brokerlocal.Ceiling, shared bool) string {
		t.Helper()
		e.st.SetGatewayFileProtocol(grant.FileProtocol)
		defer e.st.SetGatewayFileProtocol(0)
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c,
			AllowSharedAccount: shared})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	add := func(t *testing.T) string { t.Helper(); return addWith(t, files, true) }
	off, on := brokerlocal.StatusDisabled, brokerlocal.StatusActive
	for name, edit := range map[string]state.LocalEdit{
		"disable":                {Status: &off},
		"a narrower ceiling":     {Ceiling: with(func(c *brokerlocal.Ceiling) { c.Raw = brokerlocal.TierDeny })},
		"smaller files":          {Ceiling: with(func(c *brokerlocal.Ceiling) { c.MaxFileBytes = ptr(uint64(1)) })},
		"no files":               {Ceiling: with(func(c *brokerlocal.Ceiling) { c.Files = brokerlocal.TierDeny })},
		"no file host":           {FileHosts: new([]brokerlocal.FenceEntry)},
		"no shared account":      {AllowSharedAccount: ptr(false)},
		"disable and narrow":     {Status: &off, Ceiling: with(func(c *brokerlocal.Ceiling) { c.Access = brokerlocal.AccessRead })},
		"disable, not shareable": {Status: &off, AllowSharedAccount: ptr(false)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := e.st.LocalEditConnection(ctx, add(t), edit); err != nil {
				t.Error(err)
			}
		})
	}
	for name, edit := range map[string]state.LocalEdit{
		"a wider ceiling":   {Ceiling: with(func(c *brokerlocal.Ceiling) { c.MaxFileBytes = nil })},
		"disable and widen": {Status: &off, Ceiling: with(func(c *brokerlocal.Ceiling) { c.MaxFileBytes = ptr(uint64(2 << 20)) })},
		"another file host": {FileHosts: &[]brokerlocal.FenceEntry{{Scheme: "https", Host: "other.example.com", PathPrefix: "/"}}},
		"another account":   {Status: &off, Account: ptr("583231")},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := e.st.LocalEditConnection(ctx, add(t), edit); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
				t.Errorf("not refused: %v", err)
			}
		})
	}
	t.Run("a shared account", func(t *testing.T) {
		con := addWith(t, files, false)
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{AllowSharedAccount: ptr(true)}); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
			t.Errorf("not refused: %v", err)
		}
	})
	// Without file fields a ceiling allows reading files up to the manifest's size.
	denied, unlimited := wide(), wide()
	denied.Files, unlimited.Files = brokerlocal.TierDeny, brokerlocal.TierRead
	t.Run("no file fields, where files were off", func(t *testing.T) {
		if _, err := e.st.LocalEditConnection(ctx, addWith(t, denied, false), state.LocalEdit{Ceiling: ptr(wide())}); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
			t.Errorf("not refused: %v", err)
		}
	})
	t.Run("no file fields, enabled with it", func(t *testing.T) {
		con := addWith(t, unlimited, false)
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: &off}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: &on, Ceiling: ptr(wide())}); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
			t.Errorf("not refused: %v", err)
		}
	})
	t.Run("no file fields, which allows the same", func(t *testing.T) {
		if _, err := e.st.LocalEditConnection(ctx, addWith(t, unlimited, false), state.LocalEdit{Ceiling: ptr(wide())}); err != nil {
			t.Error(err)
		}
	})
	t.Run("enable", func(t *testing.T) {
		con := add(t)
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: &off}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: &on}); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
			t.Errorf("not refused: %v", err)
		}
	})
	t.Run("lock, unlock, delete", func(t *testing.T) {
		con := add(t)
		if _, _, err := e.st.SetLock(con, state.LockOptions{Access: "read", Full: true}); err != nil {
			t.Error(err)
		}
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: &off}); err != nil {
			t.Errorf("disable a locked one: %v", err)
		}
		if _, err := e.st.ClearLock(con); err != nil {
			t.Error(err)
		}
		if err := e.st.LocalDeleteConnection(ctx, con); err != nil {
			t.Error(err)
		}
	})
	t.Run("settings", func(t *testing.T) {
		e.st.SetGatewayFileProtocol(grant.FileProtocol)
		edit := func(change func(*brokerlocal.BrokerSettings)) error {
			_, err := e.st.LocalEditSettings(ctx, func(st *brokerlocal.BrokerSettings) bool { change(st); return true })
			return err
		}
		if err := edit(func(st *brokerlocal.BrokerSettings) { st.MaxInflight, st.CreationCap = 4, files }); err != nil {
			t.Fatal(err)
		}
		e.st.SetGatewayFileProtocol(0)
		if err := edit(func(st *brokerlocal.BrokerSettings) { st.MaxInflight, st.CreationCap.Raw = 2, brokerlocal.TierDeny }); err != nil {
			t.Errorf("narrower: %v", err)
		}
		// The host is replaced in place, in the slice the stored settings came with.
		for name, change := range map[string]func(*brokerlocal.BrokerSettings){
			"more at once":      func(st *brokerlocal.BrokerSettings) { st.MaxInflight = 3 },
			"another file host": func(st *brokerlocal.BrokerSettings) { st.CreationCap.FileHosts[0].Host = "other.example.com" },
			"no file fields":    func(st *brokerlocal.BrokerSettings) { st.CreationCap = wide() },
		} {
			if err := edit(change); state.Code(err) != brokerlocal.CodeGatewayUpgradeNeeded {
				t.Errorf("%s isn't refused: %v", name, err)
			}
		}
	})
}

// A connection with file limits is disabled while the broker is stopped. The broker keeps the report back from a gateway
// before file support and gives it to one that decodes the record.
func TestDisabledWithoutAGatewayIsReportedLater(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	files := wide()
	files.Files = brokerlocal.TierRead
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &files})
	if err != nil {
		t.Fatal(err)
	}
	takeReport(t, e)
	e.st.SetGatewayFileProtocol(0)
	off := brokerlocal.StatusDisabled
	if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Status: &off}); err != nil {
		t.Fatal(err)
	}
	if n := len(takeReport(t, e).GetChanges()); n != 0 {
		t.Fatalf("%d outcomes for a gateway that can't decode them", n)
	}
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	out := takeReport(t, e).GetChanges()
	if len(out) != 1 {
		t.Fatalf("%d outcomes, want the disabling", len(out))
	}
	if got, err := brokerlocal.DecodeRecord(out[0].GetObject()); err != nil || got.ID != rec.ID || got.Status != off {
		t.Fatalf("reported %+v, %v", got, err)
	}
}

// While the gateway of the session doesn't announce the file protocol, Report holds every outcome whose object has
// file fields and sends the others; they go out once a gateway announces it.
func TestReportHoldsFileFieldsForAPreFilesGateway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := uint64(1 << 20)
	files := wide()
	files.Files, files.MaxFileBytes = brokerlocal.TierRead, &n
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	withFiles, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(files)})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	ids := func() []string {
		t.Helper()
		rep, err := e.st.Report()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, o := range rep.GetChanges() {
			out = append(out, o.GetId())
		}
		return out
	}
	e.st.SetGatewayFileProtocol(0) // reconnected to a gateway before file support
	if got := ids(); len(got) != 1 || got[0] != plain.ID {
		t.Fatalf("report to a pre-files gateway: %v", got)
	}
	if got := ids(); len(got) != 0 {
		t.Fatalf("the held outcome was sent to a pre-files gateway: %v", got)
	}
	if obj, _, none, err := e.st.RecordObject(withFiles.ID); err != nil || obj != nil || none { // nor in answer to a RecordRequest, which isn't that there is none
		t.Fatalf("a record with file fields for a pre-files gateway: %x, none %v, %v", obj, none, err)
	}
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	if got := ids(); len(got) != 1 || got[0] != withFiles.ID {
		t.Fatalf("report to a gateway with file support: %v", got)
	}
}

// LocalEditSettings reads, changes and writes the settings in one step: concurrent edits all land,
// an edit that leaves the settings as they are reports false, and a settings apply in between isn't undone by the
// join cap's file fields being added afterwards.
func TestLocalEditSettingsIsAtomic(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.st.SetGatewayFileProtocol(grant.FileProtocol)
	set, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	set.MaxInflight = 4 // the operator narrows it
	if err := e.st.LocalApplySettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if _, err := e.st.LocalEditSettings(ctx, func(st *brokerlocal.BrokerSettings) bool {
				st.MaxInflight++
				return true
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	addFiles := func(st *brokerlocal.BrokerSettings) bool {
		if brokerlocal.HasFileFields(st.CreationCap) {
			return false
		}
		st.CreationCap.Files = brokerlocal.TierRead
		return true
	}
	if changed, err := e.st.LocalEditSettings(ctx, addFiles); err != nil || !changed {
		t.Fatalf("adding the file fields: %v %v", changed, err)
	}
	if changed, err := e.st.LocalEditSettings(ctx, addFiles); err != nil || changed {
		t.Fatalf("a second add changed the settings: %v %v", changed, err)
	}
	got, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxInflight != 4+n || got.CreationCap.Files != brokerlocal.TierRead {
		t.Fatalf("settings %+v, want max_inflight %d and files read", got, 4+n)
	}
}

func takeReport(t *testing.T, e *env) *brokerv1.StateReport {
	t.Helper()
	r, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	return r
}
