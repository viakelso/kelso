package state_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// newerGHES is the config test manifest as a later minor: its fence gains the host's GraphQL root.
func newerGHES(t testing.TB, edit func(*manifest.Manifest)) []byte {
	t.Helper()
	var m manifest.Manifest
	if err := json.Unmarshal(configManifest(t), &m); err != nil {
		t.Fatal(err)
	}
	m.Version = "1.1.0"
	m.Fence = map[string][]string{"default": {"https://{config.host}/api/v3/", "https://{config.host}/api/graphql"}}
	if edit != nil {
		edit(&m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// upgraded reopens the broker's state on the same store with ghes replaced by newer: the broker after an upgrade
// that brought a minor with a wider default fence.
func (e *env) upgraded(newer []byte) {
	e.t.Helper()
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		b, err := fakes.ManifestJSON(id)
		if err != nil {
			e.t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	src = append(src, state.ManifestSource{JSON: newer}, state.ManifestSource{JSON: configManifestV2(e.t)},
		state.ManifestSource{JSON: socketManifest(e.t)})
	ms, err := state.NewManifests(src)
	if err != nil {
		e.t.Fatal(err)
	}
	s, err := state.New(context.Background(), state.Config{Store: e.store, Manifests: ms, Workspace: workspace,
		BrokerID: broker, Sealing: e.sealing, Prober: e.prober, Signer: idSign, Now: e.clock.Now})
	if err != nil {
		e.t.Fatal(err)
	}
	e.st, e.ms = s, ms
}

// refreshed is the stored record with the fence and slots the broker derives now.
func (e *env) refreshed(con string) brokerlocal.ConnectionRecord {
	e.t.Helper()
	rec, ok, err := e.st.Record(con)
	if err != nil || !ok {
		e.t.Fatalf("record %s: %v %v", con, ok, err)
	}
	m, ok := e.ms.Get(rec.Connector, rec.Major)
	if !ok {
		e.t.Fatal("no manifest")
	}
	if rec.Fence, err = manifest.ResolveFence(m.Manifest, rec.Config); err != nil {
		e.t.Fatal(err)
	}
	rec.Slots = manifest.Slots(m.Manifest)
	return rec
}

func (e *env) refresh(rec brokerlocal.ConnectionRecord) *brokerv1.ChangeOutcome {
	e.t.Helper()
	return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindRefresh,
		ConnectionId: rec.ID, Object: marshal(e.t, rec)})
}

func hosts(rec brokerlocal.ConnectionRecord) []string {
	var out []string
	for _, f := range rec.Fence["default"] {
		out = append(out, f.Host+f.PathPrefix)
	}
	slices.Sort(out)
	return out
}

// A REFRESH (09 Connector updates) gives a connection the fence its connector's current minor derives from the
// stored config, without a confirmation in remote mode even for a host an owner confirmed at creation: the broker
// derives the fence, the gateway chooses nothing. Anything else in the record must be the stored one.
func TestRefresh(t *testing.T) {
	e := newEnv(t)
	owner := e.owner()
	expectOutcome(t, e.st.Apply(context.Background(), e.confirmed(e.ghesRecord(conA, "git.example.org"), owner, nil)),
		brokerlocal.OutcomeClipped, "")
	e.upgraded(newerGHES(t, nil))
	stored, _, _ := e.st.Record(conA)
	if len(stored.Fence["default"]) != 1 {
		t.Fatalf("the upgrade changed the stored fence: %v", stored.Fence)
	}
	next := e.refreshed(conA)

	for name, mut := range map[string]func(*brokerlocal.ConnectionRecord){
		"wider ceiling":   func(r *brokerlocal.ConnectionRecord) { r.Ceiling = wide() },
		"another config":  func(r *brokerlocal.ConnectionRecord) { r.Config = map[string]string{"host": "evil.example"} },
		"underived fence": func(r *brokerlocal.ConnectionRecord) { r.Fence["default"][1].Host = "evil.example" },
		"status":          func(r *brokerlocal.ConnectionRecord) { r.Status = brokerlocal.StatusDisabled },
		"scope": func(r *brokerlocal.ConnectionRecord) {
			r.Scope, r.Owner = brokerlocal.ScopePersonal, "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		"unknown connection": func(r *brokerlocal.ConnectionRecord) { r.ID = conC },
	} {
		t.Run(name, func(t *testing.T) {
			r := e.refreshed(conA)
			mut(&r)
			expectOutcome(t, e.refresh(r), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
		})
	}
	// A confirmation where none is needed is refused, never ignored.
	p := e.confirmed(next, owner, nil)
	p.Kind = state.KindRefresh
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)

	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeApplied, "")
	got, _, _ := e.st.Record(conA)
	if want := []string{"git.example.org/api/graphql", "git.example.org/api/v3/"}; !slices.Equal(hosts(got), want) {
		t.Fatalf("fence after refresh %v, want %v", hosts(got), want)
	}
	if !bytes.Equal(marshal(t, got.Ceiling), marshal(t, stored.Ceiling)) || got.Status != stored.Status {
		t.Fatalf("more than the fence changed: %+v", got)
	}
	// Again: nothing to change, still applied.
	expectOutcome(t, e.refresh(e.refreshed(conA)), brokerlocal.OutcomeApplied, "")
}

// The account pin is broker-set: a refresh may omit it and keeps it.
func TestRefreshKeepsAccount(t *testing.T) {
	e := newEnv(t)
	expectOutcome(t, e.create(e.ghesRecord(conA, "acme.ghe.com")), brokerlocal.OutcomeClipped, "")
	if _, err := e.st.LocalEditConnection(context.Background(), conA, state.LocalEdit{Account: ptr("1001")}); err != nil {
		t.Fatal(err)
	}
	e.upgraded(newerGHES(t, nil))
	next := e.refreshed(conA)
	next.Account = ""
	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeApplied, "")
	if got, _, _ := e.st.Record(conA); got.Account != "1001" || len(got.Fence["default"]) != 2 {
		t.Fatalf("after refresh: %+v", got)
	}
	next.Account = "2002"
	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
}

// A refresh is a widening: refused in local mode and under a full lock, and in confirmed mode only with an owner
// confirmation of the exact record (27).
func TestRefreshModesAndLocks(t *testing.T) {
	e := newEnv(t)
	owner := e.owner()
	expectOutcome(t, e.create(e.ghesRecord(conA, "acme.ghe.com")), brokerlocal.OutcomeClipped, "")
	e.upgraded(newerGHES(t, nil))

	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	next := e.refreshed(conA)
	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeRefused, brokerlocal.CodeCeilingLocked)
	if _, err := e.st.ClearLock(conA); err != nil {
		t.Fatal(err)
	}
	next = e.refreshed(conA)

	if _, err := e.st.SetMode(brokerlocal.ModeLocal); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)

	if _, err := e.st.SetMode(brokerlocal.ModeConfirmed); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.refresh(next), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationRequired)
	// A confirmation of another record doesn't cover this one.
	other := next
	other.Fence = map[string][]brokerlocal.FenceEntry{"default": next.Fence["default"][:1]}
	p := e.confirmed(other, owner, nil)
	p.Kind, p.Object = state.KindRefresh, marshal(t, next)
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationInvalid)
	p = e.confirmed(next, owner, nil)
	p.Kind = state.KindRefresh
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeApplied, "")
	if got, _, _ := e.st.Record(conA); len(got.Fence["default"]) != 2 {
		t.Fatalf("fence after a confirmed refresh: %v", got.Fence)
	}
}
