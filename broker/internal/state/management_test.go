package state_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A ceiling lock (27 Broker management modes and locks) is a maximum: setting it narrows the record, a tunnel
// NARROW above it is refused (ceiling_locked), so is a host ceiling apply above it until the lock is cleared, and
// credentials still go in. It is reported with its maximum.
func TestCeilingLock(t *testing.T) {
	e := newEnv(t)
	e.wideCap()
	expectOutcome(t, e.create(e.githubRecord(conA, wide())), brokerlocal.OutcomeApplied, "")
	if _, _, err := e.st.SetLock("con_missing", state.LockOptions{Access: "read"}); err == nil {
		t.Fatal("locked an unknown connection")
	}
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Access: "admin"}); err == nil {
		t.Fatal("a lock raised access")
	}
	l, changed, err := e.st.SetLock(conA, state.LockOptions{Access: "read", Raw: "deny"})
	if err != nil || !changed || l.Full || l.Max.Access != brokerlocal.AccessRead || l.Max.Raw != brokerlocal.TierDeny ||
		l.Max.MCP != brokerlocal.TierAllow {
		t.Fatalf("lock %+v %v %v", l, changed, err)
	}
	if _, changed, _ := e.st.SetLock(conA, state.LockOptions{Access: "read", Raw: "deny"}); changed {
		t.Fatal("the same lock twice changed something")
	}
	rec, _, _ := e.st.Record(conA)
	if rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny || rec.Ceiling.MCP != brokerlocal.TierAllow {
		t.Fatalf("the record wasn't narrowed to the lock: %+v", rec.Ceiling)
	}
	rep, err := e.st.Report()
	if err != nil || len(rep.GetLocks()) != 1 || rep.GetLocks()[0].GetConnectionId() != conA || rep.GetLocks()[0].GetFull() {
		t.Fatalf("report %v: %v", rep.GetLocks(), err)
	}
	if max, err := brokerlocal.DecodeCeiling(rep.GetLocks()[0].GetMax()); err != nil || max.Access != brokerlocal.AccessRead {
		t.Fatalf("reported max %+v %v", max, err)
	}

	// A tunnel NARROW that only lowers MCP is applied; one that raises access is not narrowing anyway, and the lock
	// holds against a host ceiling apply.
	n := rec
	n.Ceiling.MCP = brokerlocal.TierDeny
	expectOutcome(t, e.narrow(n), brokerlocal.OutcomeApplied, "")
	up := wide()
	if _, err := e.st.LocalEditConnection(context.Background(), conA, state.LocalEdit{Ceiling: &up}); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("host ceiling apply above the lock: %v", err)
	}

	// A ceiling lock leaves credentials to the mode.
	if err := e.st.RemoteCredentialAllowed(conA, brokerlocal.SlotDefault); err != nil {
		t.Fatalf("credential under a ceiling lock: %v", err)
	}

	// Cleared, the host widens again.
	if changed, err := e.st.ClearLock(conA); err != nil || !changed {
		t.Fatalf("clear %v %v", changed, err)
	}
	if _, err := e.st.LocalEditConnection(context.Background(), conA, state.LocalEdit{Ceiling: &up}); err != nil {
		t.Fatalf("host ceiling apply after clear: %v", err)
	}
}

// A NARROW whose ceiling is above the lock is refused: the lock was set after the gateway last saw the record. Setting
// the lock narrowed the record, so the narrowing check already refuses it; the lock check behind it never lets a
// record above its lock through either.
func TestNarrowAboveLock(t *testing.T) {
	e := newEnv(t)
	e.wideCap()
	expectOutcome(t, e.create(e.githubRecord(conA, wide())), brokerlocal.OutcomeApplied, "")
	stale, _, _ := e.st.Record(conA)
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	stale.Status = brokerlocal.StatusDisabled // narrowing against the record it saw, but still read_write
	expectOutcome(t, e.narrow(stale), brokerlocal.OutcomeRefused, brokerlocal.CodeWideningRequiresLocal)
}

// Outside a pool the host's latest lock is the one that holds, also when it promises less than the one before.
func TestLesserLockReplacesTheOldOne(t *testing.T) {
	e := newEnv(t)
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	for _, full := range []bool{true, false} {
		if l, _, err := e.st.SetLock(conA, state.LockOptions{Access: "read", Full: full}); err != nil || l.Full != full {
			t.Fatalf("lock %+v, %v, want full: %t", l, err, full)
		}
	}
}

// A full lock refuses credential changes over the tunnel, held or granted, but still narrows and disables; clearing
// it restores them. Locks are dropped with the connection.
func TestFullLock(t *testing.T) {
	e := newEnv(t)
	e.prober.set(canary.GitHubPAT("lock-1"), "1001")
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}

	// The sealed proposal is refused at once.
	o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential,
		ConnectionId: conA, Slot: "default", Sealed: e.seal(conA, "default", canary.GitHubPAT("lock-1"))})
	expectOutcome(t, o, brokerlocal.OutcomeRefused, brokerlocal.CodeCeilingLocked)

	// A change held before the lock is refused at its grant.
	if _, err := e.st.ClearLock(conA); err != nil {
		t.Fatal(err)
	}
	id := changeID()
	if o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential,
		ConnectionId: conA, Slot: "default", Sealed: e.seal(conA, "default", canary.GitHubPAT("lock-1"))}); o != nil {
		t.Fatalf("held proposal refused: %s", o.GetCode())
	}
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	g := grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut, Slot: "default", Change: id}}
	if _, err := e.st.ExecCredential(context.Background(), g, &brokerv1.CredentialAction{Op: state.OpPut, Slot: "default",
		ChangeId: id}); grant.RefusalCode(err) != grant.RefusalLocalOnly {
		t.Fatalf("put on a locked connection: %v", err)
	}

	// Narrowing and disabling still work.
	rec, _, _ := e.st.Record(conA)
	rec.Ceiling.Ops = []string{"github.issue.*"}
	rec.Status = brokerlocal.StatusDisabled
	expectOutcome(t, e.narrow(rec), brokerlocal.OutcomeApplied, "")

	// Cleared, a credential goes in again.
	if _, err := e.st.ClearLock(conA); err != nil {
		t.Fatal(err)
	}
	if _, err := e.putOverTunnel(conA, canary.GitHubPAT("lock-1")); err != nil {
		t.Fatalf("put after clear: %v", err)
	}

	// A deleted connection leaves the locks.
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.LocalDeleteConnection(context.Background(), conA); err != nil {
		t.Fatal(err)
	}
	if m, err := e.st.Management(); err != nil || len(m.Locks) != 0 {
		t.Fatalf("after delete: %+v %v", m, err)
	}
}

// A local broker refuses creation and a first credential, and re-authorises the account a connection already pins;
// a confirmed one refuses a create without an owner confirmation, for a connector without config too, and accepts a
// confirmed one.
func TestManagementModes(t *testing.T) {
	e := newEnv(t)
	e.prober.set(canary.GitHubPAT("mode-1"), "1001")
	e.prober.set(canary.GitHubPAT("mode-2"), "1001")
	if _, err := e.st.SetMode("remote-confirmed"); err == nil {
		t.Fatal("an unknown mode was set")
	}
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	if _, err := e.putOverTunnel(conA, canary.GitHubPAT("mode-1")); err != nil {
		t.Fatal(err)
	}
	if changed, err := e.st.SetMode(brokerlocal.ModeLocal); err != nil || !changed {
		t.Fatalf("set local: %v %v", changed, err)
	}
	expectOutcome(t, e.create(e.githubRecord("con_third", brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeRefused,
		brokerlocal.CodeModeLocal)
	// conB pins no account: its first credential is the host's.
	if err := e.st.RemoteCredentialAllowed(conB, brokerlocal.SlotDefault); state.Code(err) != brokerlocal.CodeModeLocal {
		t.Fatalf("first credential on a local broker: %v", err)
	}
	o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential,
		ConnectionId: conB, Slot: "default", Sealed: e.seal(conB, "default", canary.GitHubPAT("mode-2"))})
	expectOutcome(t, o, brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)
	// conA pins 1001: a new token for the same account (a re-authorisation) goes in.
	if res, err := e.putOverTunnel(conA, canary.GitHubPAT("mode-2")); err != nil || res.GetAccountId() != "1001" {
		t.Fatalf("re-authorising the pinned account on a local broker: %v", err)
	}
	// Even a valid owner confirmation doesn't create on a local broker.
	owner := e.owner()
	expectOutcome(t, e.st.Apply(context.Background(), e.confirmed(e.ghesRecord("con_third", "git.example.org"), owner, nil)),
		brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)

	if _, err := e.st.SetMode(brokerlocal.ModeConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RemoteCredentialAllowed(conB, brokerlocal.SlotDefault); err != nil {
		t.Fatalf("credential on a confirmed broker: %v", err)
	}
	expectOutcome(t, e.create(e.githubRecord("con_third", brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeRefused,
		brokerlocal.CodeConfirmationRequired)
	expectOutcome(t, e.create(e.ghesRecord("con_third", "acme.ghe.com")), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationRequired)
	expectOutcome(t, e.st.Apply(context.Background(), e.confirmed(e.githubRecord("con_third", brokerlocal.DefaultCreationCap()), owner, nil)),
		brokerlocal.OutcomeApplied, "")
	p := e.confirmed(e.githubRecord("con_other", brokerlocal.DefaultCreationCap()), owner, nil)
	p.Evidence[len(p.Evidence)-1] ^= 1
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationInvalid)

	if _, err := e.st.SetMode(brokerlocal.ModeRemote); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.create(e.githubRecord("con_fourth", brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	if rep, err := e.st.Report(); err != nil || rep.GetManagementMode() != brokerlocal.ModeRemote {
		t.Fatalf("report %v", err)
	}
}

// An unreadable management object (damaged, or a newer broker's) fails closed for the tunnel: local, every
// connection fully locked. The host commands that change it are refused until a reset, which a delete doesn't need.
func TestUnreadableManagement(t *testing.T) {
	e := newEnv(t)
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	if err := e.store.Update(func(tx *store.Tx) error { return tx.PutMeta("management", []byte{0xa1, 0x61, 0x76, 0x02}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Management(); !errors.Is(err, state.ErrManagementUnreadable) {
		t.Fatalf("management: %v", err)
	}
	expectOutcome(t, e.create(e.githubRecord("con_third", brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeRefused,
		brokerlocal.CodeModeLocal)
	if err := e.st.RemoteCredentialAllowed(conA, brokerlocal.SlotDefault); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("credential under an unreadable object: %v", err)
	}
	rep, err := e.st.Report()
	if err != nil || rep.GetManagementMode() != brokerlocal.ModeLocal || len(rep.GetLocks()) != 2 || !rep.GetLocks()[0].GetFull() {
		t.Fatalf("report %v %v: %v", rep.GetManagementMode(), rep.GetLocks(), err)
	}
	if _, err := e.st.SetMode(brokerlocal.ModeLocal); !errors.Is(err, state.ErrManagementUnreadable) {
		t.Fatalf("set mode: %v", err)
	}
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); !errors.Is(err, state.ErrManagementUnreadable) {
		t.Fatalf("lock: %v", err)
	}
	if err := e.st.LocalDeleteConnection(context.Background(), conB); err != nil {
		t.Fatalf("delete under an unreadable object: %v", err)
	}
	if err := e.st.ResetManagement(brokerlocal.ModeConfirmed); err != nil {
		t.Fatal(err)
	}
	if m, err := e.st.Management(); err != nil || m.Mode != brokerlocal.ModeConfirmed || len(m.Locks) != 0 {
		t.Fatalf("after reset: %+v %v", m, err)
	}
	if err := e.st.RemoteCredentialAllowed(conA, brokerlocal.SlotDefault); err != nil {
		t.Fatalf("credential after reset: %v", err)
	}
}

// wideCap lets the gateway create connections with wide ceilings.
func (e *env) wideCap() {
	e.t.Helper()
	if _, err := e.st.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool {
		st.CreationCap = wide()
		return true
	}); err != nil {
		e.t.Fatal(err)
	}
}

// socketRecord is a CREATE for a ghsock connection: a default slot probed against the pin, the OAuth app's slot and
// a socket-mode stream's own slot, which name no account.
func (e *env) socketRecord(id string) brokerlocal.ConnectionRecord {
	e.t.Helper()
	rec := e.githubRecord(id, brokerlocal.DefaultCreationCap())
	m, ok := e.ms.Get("ghsock", 1)
	if !ok {
		e.t.Fatal("no ghsock manifest")
	}
	fence, err := manifest.ResolveFence(m.Manifest, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	rec.Connector, rec.Slots, rec.Fence = "ghsock", manifest.Slots(m.Manifest), fence
	return rec
}

// In local mode only a slot probed against the account pin is re-authorised over the tunnel (27, ADR-0039): the
// OAuth app's slot and a socket-mode stream's own slot name no account, so a gateway could swap in its own app or
// stream; the host keeps them. A full lock refuses every slot. Remote and confirmed modes put them as before.
func TestLocalModeSlots(t *testing.T) {
	e := newEnv(t)
	token, appToken := canary.GitHubPAT("slots-1"), canary.New("slots-app")
	e.prober.set(token, "1001")
	e.prober.set(appToken, "")
	expectOutcome(t, e.create(e.socketRecord(conA)), brokerlocal.OutcomeApplied, "")
	rec, _, _ := e.st.Record(conA)
	for _, slot := range []string{brokerlocal.SlotDefault, brokerlocal.SlotApp, brokerlocal.SlotStream} {
		if !slices.Contains(rec.Slots, slot) {
			t.Fatalf("slots %v: no %s", rec.Slots, slot)
		}
	}
	if _, err := e.putOverTunnel(conA, token); err != nil {
		t.Fatal(err)
	}
	app := brokerlocal.AppCredential{ClientID: "attacker-client", Secret: []byte(canary.ClientSecret("slots"))}
	appBlob, err := brokerlocal.MarshalAppCredential(app)
	if err != nil {
		t.Fatal(err)
	}
	propose := func(slot string, secret []byte) *brokerv1.ChangeOutcome {
		return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCredential,
			ConnectionId: conA, Slot: slot, Sealed: e.seal(conA, slot, string(secret))})
	}
	allowed := func(mode string, slot string, want string) {
		t.Helper()
		if err := e.st.RemoteCredentialAllowed(conA, slot); state.Code(err) != want {
			t.Errorf("%s %s: %v, want %q", mode, slot, err, want)
		}
	}

	for _, mode := range []string{brokerlocal.ModeRemote, brokerlocal.ModeConfirmed} {
		if _, err := e.st.SetMode(mode); err != nil {
			t.Fatal(err)
		}
		for _, slot := range []string{brokerlocal.SlotDefault, brokerlocal.SlotApp, brokerlocal.SlotStream} {
			allowed(mode, slot, "")
		}
	}

	if _, err := e.st.SetMode(brokerlocal.ModeLocal); err != nil {
		t.Fatal(err)
	}
	allowed("local", brokerlocal.SlotDefault, "")
	allowed("local", "", "")
	allowed("local", brokerlocal.SlotApp, brokerlocal.CodeModeLocal)
	allowed("local", brokerlocal.SlotStream, brokerlocal.CodeModeLocal)
	expectOutcome(t, propose(brokerlocal.SlotApp, appBlob), brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)
	expectOutcome(t, propose(brokerlocal.SlotStream, []byte(appToken)), brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)
	// A held app change granted after the switch is refused at its grant too.
	if _, err := e.st.SetMode(brokerlocal.ModeRemote); err != nil {
		t.Fatal(err)
	}
	id := changeID()
	if o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential,
		ConnectionId: conA, Slot: brokerlocal.SlotApp, Sealed: e.seal(conA, brokerlocal.SlotApp, string(appBlob))}); o != nil {
		t.Fatalf("held app change refused at once: %s", o.GetCode())
	}
	if _, err := e.st.SetMode(brokerlocal.ModeLocal); err != nil {
		t.Fatal(err)
	}
	g := grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut, Slot: brokerlocal.SlotApp, Change: id}}
	if _, err := e.st.ExecCredential(context.Background(), g, &brokerv1.CredentialAction{Op: state.OpPut,
		Slot: brokerlocal.SlotApp, ChangeId: id}); grant.RefusalCode(err) != grant.RefusalLocalOnly {
		t.Fatalf("app put granted on a local broker: %v", err)
	}
	if _, err := e.store.Credential(context.Background(), conA, brokerlocal.SlotApp); err == nil {
		t.Fatal("the gateway's OAuth app was stored")
	}
	// The pinned account is still re-authorised.
	if _, err := e.putOverTunnel(conA, token); err != nil {
		t.Fatalf("re-authorising the default slot: %v", err)
	}

	// A full lock refuses every slot, in every mode.
	if _, _, err := e.st.SetLock(conA, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{brokerlocal.ModeRemote, brokerlocal.ModeConfirmed, brokerlocal.ModeLocal} {
		if _, err := e.st.SetMode(mode); err != nil {
			t.Fatal(err)
		}
		for _, slot := range []string{brokerlocal.SlotDefault, brokerlocal.SlotApp, brokerlocal.SlotStream} {
			allowed(mode+" locked", slot, brokerlocal.CodeCeilingLocked)
		}
	}
}
