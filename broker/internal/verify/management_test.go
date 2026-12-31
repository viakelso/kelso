package verify_test

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A fully locked connection (27 Broker management modes and locks) refuses every credential change the gateway
// grants, before anything runs; a check still runs, and clearing the lock restores the usual refusals.
func TestLockedConnectionCredentialActions(t *testing.T) {
	h := newHarness(t)
	run := func(op string) *brokerv1.ExecResult {
		a := grant.Action{K: grant.ActionCredential, Op: op, Slot: brokerlocal.SlotDefault}
		ca := &brokerv1.CredentialAction{Op: op, Slot: brokerlocal.SlotDefault}
		switch op {
		case "put", "rotate":
			a.Change, ca.ChangeId = "chg_1", "chg_1"
		case "oauth.complete":
			sh := sha256.Sum256([]byte("brk.con.state"))
			a.SH, ca.OauthState = sh[:], "brk.con.state"
		}
		return h.execCred(h.credGrant(a), ca).Frame
	}
	if _, _, err := h.state.SetLock(h.con, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"put", "rotate", "oauth.begin", "oauth.complete"} {
		if r := run(op); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
			t.Errorf("%s on a locked connection: %v %s", op, r.GetStatus(), r.GetRefusal())
		}
	}
	if r := run("check"); r.GetRefusal() == grant.RefusalLocalOnly {
		t.Errorf("check refused as local_only on a locked connection")
	}
	if _, err := h.state.ClearLock(h.con); err != nil {
		t.Fatal(err)
	}
	if r := run("put"); r.GetRefusal() != grant.RefusalChangeRequired {
		t.Errorf("put after clear: %v %s", r.GetStatus(), r.GetRefusal())
	}
}

// hostFlows stands in for the broker's OAuth package: hostState is a flow the local operator began, and every
// credential action that reaches it is recorded and succeeds.
type hostFlows struct {
	hostState string
	ran       []string
	err       error // what every action ends with
}

func (f *hostFlows) ExecCredential(_ context.Context, _ grant.Grant, a *brokerv1.CredentialAction) (*brokerv1.CredentialResult, error) {
	f.ran = append(f.ran, a.GetOp())
	if f.err != nil {
		return nil, f.err
	}
	return &brokerv1.CredentialResult{}, nil
}

func (f *hostFlows) LocalFlow(_, _, st string) bool { return st == f.hostState }

// The oauth.complete of a sign-in the host began still runs on a fully locked connection: the host set the lock and
// began the flow. One the gateway began is refused before it reaches the OAuth package.
func TestLockedConnectionHostFlow(t *testing.T) {
	h := newHarness(t)
	flows := &hostFlows{hostState: "brk.con.host"}
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Outbound: h.out,
		Scanner: testScanner{}, Credentials: flows, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.state.SetLock(h.con, state.LockOptions{Full: true}); err != nil {
		t.Fatal(err)
	}
	complete := func(st string) *brokerv1.ExecResult {
		sh := sha256.Sum256([]byte(st))
		g := h.credGrant(grant.Action{K: grant.ActionCredential, Op: "oauth.complete", Slot: brokerlocal.SlotDefault, SH: sh[:]})
		return exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "c1", Grant: h.sign(h.gk, g),
			Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "oauth.complete",
				Slot: brokerlocal.SlotDefault, OauthState: st, OauthCode: "c"}}}, nil).Frame
	}
	if r := complete("brk.con.gateway"); r.GetRefusal() != grant.RefusalLocalOnly || len(flows.ran) != 0 {
		t.Fatalf("a gateway-begun flow on a locked connection: %v %s, ran %v", r.GetStatus(), r.GetRefusal(), flows.ran)
	}
	if r := complete("brk.con.host"); r.GetStatus() == brokerv1.ExecResult_REFUSED || len(flows.ran) != 1 {
		t.Fatalf("a host-begun flow on a locked connection: %v %s, ran %v", r.GetStatus(), r.GetRefusal(), flows.ran)
	}
}

// The person who runs the broker finds in its log, once, why a sign-in couldn't reach the service. Other refusals of a
// sign-in leave no line, and the gateway gets no internal reason of theirs.
func TestUnreachableSignInIsLogged(t *testing.T) {
	h := newHarness(t)
	const detail = "https://auth.fakes.test: the host name doesn't resolve"
	flows := &hostFlows{}
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Outbound: h.out,
		Scanner: testScanner{}, Credentials: flows, Receipts: h.receipts, Log: slog.New(slog.NewTextHandler(h.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code, reason string
		lines        int
	}{{grant.RefusalOAuthCodeRejected, "code exchange", 0}, {grant.RefusalRateLimited, "internal", 0}, {grant.RefusalEndpointUnreachable, detail, 1}} {
		flows.err = &grant.Error{Code: tc.code, Reason: tc.reason}
		sh := sha256.Sum256([]byte("brk.con.x"))
		g := h.credGrant(grant.Action{K: grant.ActionCredential, Op: "oauth.complete", Slot: brokerlocal.SlotDefault, SH: sh[:]})
		r := exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "c1", Grant: h.sign(h.gk, g),
			Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "oauth.complete",
				Slot: brokerlocal.SlotDefault, OauthState: "brk.con.x", OauthCode: "the-code"}}}, nil).Frame
		if d := r.GetRefusalDetail(); (d != "") != (tc.code == grant.RefusalEndpointUnreachable) {
			t.Fatalf("%s: detail %q", tc.code, d)
		}
		if r.GetRefusal() != tc.code {
			t.Fatalf("%v %s, want %s", r.GetStatus(), r.GetRefusal(), tc.code)
		}
		logs := h.logs.String()
		if n := strings.Count(logs, "could not reach the service"); n != tc.lines || tc.lines > 0 && !strings.Contains(logs, detail) {
			t.Errorf("%s: %d lines: %s", tc.code, n, logs)
		}
		if strings.Contains(logs, "the-code") || strings.Contains(logs, "brk.con.x") {
			t.Error("the log has the code or the state")
		}
	}
}

// On a local broker a credential grant for the OAuth app's slot or a socket-mode stream's own slot is refused before
// anything runs, even on a connection that pins an account (27, ADR-0039): neither names an account the pin could
// hold. The default slot is re-authorised.
func TestLocalModeCredentialSlots(t *testing.T) {
	editManifest = func(id string, m *manifest.Manifest) {
		if id != fakes.ServiceGitHub {
			return
		}
		m.Fence[brokerlocal.SlotStream] = m.Fence[brokerlocal.SlotDefault]
		m.Streams = []manifest.Stream{{Kind: "github.socket_mode", Mechanism: manifest.StreamSocketMode, Slot: brokerlocal.SlotStream,
			Connect: &manifest.StreamConnect{Method: "POST", Path: "/apps.connections.open", URLPointer: "/url"},
			Ack:     "/envelope_id", ReconcileS: 300, Targets: map[string]string{"repo": "/payload/repo"}}}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	put := func(slot string) *brokerv1.ExecResult {
		a := grant.Action{K: grant.ActionCredential, Op: "put", Slot: slot, Change: "chg_1"}
		return h.execCred(h.credGrant(a), &brokerv1.CredentialAction{Op: "put", Slot: slot, ChangeId: "chg_1"}).Frame
	}
	// Remote: every slot passes the mode and then needs its held change.
	for _, slot := range []string{brokerlocal.SlotApp, brokerlocal.SlotStream, brokerlocal.SlotDefault} {
		if r := put(slot); r.GetRefusal() != grant.RefusalChangeRequired {
			t.Errorf("%s on a remote broker: %v %s", slot, r.GetStatus(), r.GetRefusal())
		}
	}
	if _, err := h.state.SetMode(brokerlocal.ModeLocal); err != nil {
		t.Fatal(err)
	}
	for _, slot := range []string{brokerlocal.SlotApp, brokerlocal.SlotStream} {
		if r := put(slot); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
			t.Errorf("%s on a local broker: %v %s", slot, r.GetStatus(), r.GetRefusal())
		}
	}
	// The default slot passes the mode: it then needs its held change, as anywhere.
	if r := put(brokerlocal.SlotDefault); r.GetRefusal() != grant.RefusalChangeRequired {
		t.Errorf("default on a local broker: %v %s", r.GetStatus(), r.GetRefusal())
	}
}
