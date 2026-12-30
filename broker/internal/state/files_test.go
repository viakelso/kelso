package state_test

import (
	"context"
	"sync"
	"testing"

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
	// Back on a pre-files gateway, a change that keeps file fields is refused and one that drops them goes through.
	e.st.SetGatewayFileProtocol(0)
	off := "disabled"
	_, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Status: &off})
	upgrade("an edit that keeps file fields", err)
	if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Ceiling: ptr(wide())}); err != nil {
		t.Fatal(err)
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
	if obj, err := e.st.RecordObject(withFiles.ID); err != nil || obj != nil { // nor in answer to a RecordRequest
		t.Fatalf("a record with file fields for a pre-files gateway: %x, %v", obj, err)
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
