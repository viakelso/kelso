package main

import (
	"encoding/json"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// A gateway that ignores the mode and locks the broker reports (27 Broker management modes and locks) still can't
// make the changes they forbid: the broker enforces them on every frame. The fake gateway sends a CREATE on a local
// broker, a credential to a connection without an account pin, one to a fully locked connection, and a NARROW above
// a lock, as proposals and as grants; all are refused, and a re-authorisation of a pinned account goes in.
func TestTunnelIgnoringManagementIsRefused(t *testing.T) {
	h := newHost(t)
	h.join()
	var pinned, bare recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &pinned); err != nil {
		t.Fatal(err)
	}
	h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", pinned.ID)
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-",
		"--label", "bare")), &bare); err != nil {
		t.Fatal(err)
	}
	h.ok("", "manage", "set", "local")
	h.ok("", "lock", "set", bare.ID, "--access", "read")

	a, s := h.run()
	s.Next(t, func(f *brokerv1.BrokerFrame) bool {
		st := f.GetState()
		return st != nil && st.GetManagementMode() == brokerlocal.ModeLocal && len(st.GetLocks()) == 1
	})
	outcome := func(changeID string) *brokerv1.ChangeOutcome {
		t.Helper()
		var got *brokerv1.ChangeOutcome
		s.Next(t, func(f *brokerv1.BrokerFrame) bool {
			for _, c := range f.GetState().GetChanges() {
				if c.GetChangeId() == changeID {
					got = c
					return true
				}
			}
			return false
		})
		return got
	}
	send := func(p *brokerv1.ChangeProposal) {
		t.Helper()
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Change{Change: p}}); err != nil {
			t.Fatal(err)
		}
	}
	propose := func(p *brokerv1.ChangeProposal) *brokerv1.ChangeOutcome {
		t.Helper()
		send(p)
		return outcome(p.GetChangeId())
	}
	expect := func(what string, o *brokerv1.ChangeOutcome, status, code string) {
		t.Helper()
		if o.GetStatus() != status || o.GetCode() != code {
			t.Fatalf("%s: %s/%s, want %s/%s", what, o.GetStatus(), o.GetCode(), status, code)
		}
	}
	sealed := func(change, con string) *brokerv1.ChangeProposal {
		t.Helper()
		rec, _, err := a.state.Record(con)
		if err != nil {
			t.Fatal(err)
		}
		number, err := a.state.EntryNumber(con, brokerlocal.SlotDefault)
		if err != nil { // none where the credential would be refused
			number = make([]byte, hpke.NumberSize)
		}
		b, err := hpke.SealEntry(a.id.SealingPublic(), number, tunneltest.Workspace, a.cfg.BrokerID, con, brokerlocal.SlotDefault,
			a.state.Destination(rec), []byte(fakes.GitHubToken))
		if err != nil {
			t.Fatal(err)
		}
		return &brokerv1.ChangeProposal{ChangeId: change, Kind: state.KindCredential, ConnectionId: con, Slot: brokerlocal.SlotDefault,
			Sealed: b, Number: number}
	}

	putGrant := func(execID, con, change string) *brokerv1.ExecResult {
		t.Helper()
		r, _ := s.Exec(t, &brokerv1.ExecRequest{ExecId: execID, Grant: h.grant(a, con, grant.Action{K: grant.ActionCredential,
			Op: "put", Slot: brokerlocal.SlotDefault, Change: change}, "write"),
			Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "put",
				Slot: brokerlocal.SlotDefault, ChangeId: change}}}, nil)
		return r
	}

	// CREATE on a local broker.
	rec, _, err := a.state.Record(bare.ID)
	if err != nil {
		t.Fatal(err)
	}
	created := rec
	created.ID, created.Account = "con_gateway_made", ""
	obj, err := brokerlocal.Marshal(created)
	if err != nil {
		t.Fatal(err)
	}
	expect("create on a local broker", propose(&brokerv1.ChangeProposal{ChangeId: "chg_create", Kind: state.KindCreate,
		ConnectionId: created.ID, Object: obj}), brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)

	// A first credential on a local broker: as a proposal, and as a grant naming it.
	expect("first credential on a local broker", propose(sealed("chg_first", bare.ID)),
		brokerlocal.OutcomeRefused, brokerlocal.CodeModeLocal)
	if r := putGrant("x_first", bare.ID, "chg_first"); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
		t.Fatalf("first credential by grant: %v", r)
	}

	// A NARROW whose ceiling is above the lock (the gateway's stale read_write view).
	stale := rec
	stale.Ceiling.Access, stale.Status = brokerlocal.AccessReadWrite, brokerlocal.StatusDisabled
	obj, _ = brokerlocal.Marshal(stale)
	if o := propose(&brokerv1.ChangeProposal{ChangeId: "chg_narrow", Kind: state.KindNarrow, ConnectionId: bare.ID,
		Object: obj}); o.GetStatus() != brokerlocal.OutcomeRefused {
		t.Fatalf("narrow above the lock: %s/%s", o.GetStatus(), o.GetCode())
	}

	// Re-authorising the account the connection pins goes in, until a full lock: then the held change is refused at
	// its grant, and a new one at once.
	send(sealed("chg_reauth", pinned.ID)) // held: no outcome until its grant
	h.ok("", "lock", "set", pinned.ID, "--full")
	if r := putGrant("x_locked", pinned.ID, "chg_reauth"); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
		t.Fatalf("held credential on a fully locked connection: %v", r)
	}
	expect("credential on a fully locked connection", propose(sealed("chg_locked", pinned.ID)),
		brokerlocal.OutcomeRefused, brokerlocal.CodeCeilingLocked)
	h.ok("", "lock", "clear", pinned.ID)
	send(sealed("chg_reauth2", pinned.ID))
	if r := putGrant("x_reauth", pinned.ID, "chg_reauth2"); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("re-authorising the pinned account on a local broker: %v", r)
	}
}
