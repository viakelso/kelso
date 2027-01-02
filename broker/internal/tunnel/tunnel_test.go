package tunnel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"viakelso.com/kelso/broker/internal/store"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/sas"
)

func TestJoin(t *testing.T) {
	gw := tunneltest.Start(t)
	gw.SetPending(2)
	id, err := tunnel.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pending := 0
	j := &tunnel.Join{Gateway: gateway(gw), ID: id, Token: tunneltest.JoinToken, TrustBundleHash: gw.TrustBundleHash,
		Poll: 5 * time.Millisecond, Pending: func() { pending++ }}
	res, err := j.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("pending callback ran %d times", pending)
	}
	if res.BrokerID != id.BrokerID() || res.Workspace != tunneltest.Workspace || res.Group != tunneltest.Group ||
		!gatewayid.EqualGID(res.GID, gw.GID) || !bytes.Equal(res.TrustBundle, gw.TrustBundle) {
		t.Fatalf("joined %+v", res)
	}
	if reg, _, disc := gw.Counts(); reg != 3 || disc != 3 {
		t.Fatalf("registers %d discoveries %d", reg, disc)
	}
	code, err := id.SAS(gw.GID, tunneltest.JoinTokenID)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := sas.Derive(id.Public(), id.SealingPublic(), gw.GID, tunneltest.JoinTokenID)
	if code != want {
		t.Fatal("SAS differs from pkg/sas")
	}
	if _, err := id.TLSCertificate(res.Certificate); err != nil {
		t.Fatal(err)
	}
}

func TestJoinRefusals(t *testing.T) {
	gw := tunneltest.Start(t)
	id, _ := tunnel.NewIdentity()
	run := func(j *tunnel.Join) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := j.Run(ctx)
		return err
	}
	bad := bytes.Repeat([]byte{1}, 32)
	if err := run(&tunnel.Join{Gateway: gateway(gw), ID: id, Token: tunneltest.JoinToken, TrustBundleHash: bad}); err == nil {
		t.Fatal("a trust bundle that doesn't match the join token was accepted")
	}
	if err := run(&tunnel.Join{Gateway: gateway(gw), ID: id, Token: "kelso_join_", TrustBundleHash: gw.TrustBundleHash}); !errors.Is(err, tunnel.ErrJoinToken) {
		t.Fatalf("malformed token: %v", err)
	}
	// Another gateway identity pinned: the TLS binding is not signed by it, and the token is never sent.
	reg0, _, _ := gw.Counts()
	other := &tunnel.Gateway{URL: gw.URL, GID: bad, RootCAs: gw.RootCAs()}
	if err := run(&tunnel.Join{Gateway: other, ID: id, Token: tunneltest.JoinToken, TrustBundleHash: gw.TrustBundleHash}); !errors.Is(err, tunnel.ErrIdentityChanged) {
		t.Fatalf("wrong gid: %v", err)
	}
	gw.BreakBinding(true)
	if err := run(&tunnel.Join{Gateway: gateway(gw), ID: id, Token: tunneltest.JoinToken, TrustBundleHash: gw.TrustBundleHash}); !errors.Is(err, tunnel.ErrBindingMissing) {
		t.Fatalf("binding for another key: %v", err)
	}
	if reg, _, _ := gw.Counts(); reg != reg0 {
		t.Fatal("the join token was sent before the gateway identity was checked")
	}
}

func TestJoinTokenID(t *testing.T) {
	tests := map[string]string{
		"kelso_join_1_secret":         "join_1",
		"kelso_join_abc9_s_e_c_r_e_t": "join_abc9",
		"kelso_join_":                 "",
		"kelso_join_1_":               "",
		"kelso_join__x":               "",
		"kelso_join_a-b_x":            "",
		"join_1_secret":               "",
	}
	for tok, want := range tests {
		got, err := tunnel.JoinTokenID(tok)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("JoinTokenID(%q) = %q, %v", tok, got, err)
		}
	}
}

func FuzzJoinTokenID(f *testing.F) {
	f.Add("kelso_join_1_secret")
	f.Fuzz(func(t *testing.T, s string) {
		id, err := tunnel.JoinTokenID(s)
		if err == nil && (len(id) < 6 || len(s) > tunnel.MaxJoinTokenLen) {
			t.Fatalf("accepted %q as %q", s, id)
		}
	})
}

func TestGatewayIdentityRotation(t *testing.T) {
	gw := tunneltest.Start(t)
	var repinned []byte
	g := gateway(gw)
	g.OnRotated = func(gid []byte) { repinned = gid }
	next := gw.RotateIdentity(true)
	conn, err := g.Dial(context.Background())
	if err != nil {
		t.Fatalf("a chained rotation was refused: %v", err)
	}
	_ = conn.Close()
	if !gatewayid.EqualGID(repinned, next) || !gatewayid.EqualGID(g.Pinned(), next) {
		t.Fatal("the new identity was not re-pinned")
	}
	gw.RotateIdentity(false)
	if _, err := g.Dial(context.Background()); !errors.Is(err, tunnel.ErrIdentityChanged) {
		t.Fatalf("an unchained identity change: %v", err)
	}
}

func TestSessionHelloAndReport(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	h := s.Hello
	if h.GetBrokerId() != b.joined.BrokerID || len(h.GetProtocolVersions()) != 1 || h.GetProtocolVersions()[0] != 1 ||
		h.GetMaxInflight() != 4 || h.GetStoreMode() != "local" || len(h.GetStateDigest()) != 32 || len(h.GetManifests()) == 0 {
		t.Fatalf("hello %v", h)
	}
	if s.Cert.Subject.CommonName != b.joined.BrokerID {
		t.Fatal("the tunnel was not authenticated with the broker certificate")
	}
	rep := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil }).GetState()
	// The trust bundle pin was a local change; it is reported.
	if len(rep.GetStateDigest()) != 32 || len(rep.GetChanges()) != 1 || rep.GetChanges()[0].GetId() != state.TrustBundleID {
		t.Fatalf("report %v", rep)
	}
	// A local change reaches the gateway on Notify.
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}
	rec, err := b.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1,
		Ceiling: &c, Label: "work"})
	if err != nil {
		t.Fatal(err)
	}
	b.client.Notify()
	rep = s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil }).GetState()
	if len(rep.GetChanges()) != 1 || rep.GetChanges()[0].GetId() != rec.ID || rep.GetChanges()[0].GetLabel() != "work" ||
		rep.GetChanges()[0].GetStatus() != brokerlocal.OutcomeAppliedLocally {
		t.Fatalf("local change report %v", rep)
	}
}

func TestSessionExecBodies(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	body := make([]byte, 200<<10+17)
	_, _ = rand.Read(body)
	req := &brokerv1.ExecRequest{ExecId: "e1", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
		Method: "POST", Url: "https://api.github.com/x", BodySize: uint64(len(body))}}}
	res, got := s.Exec(t, req, body)
	if res.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(got, body) || !bytes.Equal(b.exec.body("e1"), body) {
		t.Fatalf("echo: %v, %d bytes back", res, len(got))
	}
	// No body: no ExecBody frames.
	res, got = s.Exec(t, &brokerv1.ExecRequest{ExecId: "e2", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
		Method: "GET", Url: "https://api.github.com/x"}}}, nil)
	if res.GetStatus() != brokerv1.ExecResult_OK || got != nil {
		t.Fatal("empty body")
	}
	// Chunks out of order, oversize chunks, a short last chunk and an oversize body are refused.
	send := func(f *brokerv1.GatewayFrame) {
		if err := s.Send(f); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(id string, size uint64) {
		send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: id,
			Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "POST", BodySize: size}}}}})
	}
	chunk := func(id string, seq uint32, n int, last bool) {
		send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Body{Body: &brokerv1.ExecBody{ExecId: id, Seq: seq,
			Data: make([]byte, n), Last: last}}})
	}
	exec("e3", 10)
	chunk("e3", 1, 10, true)
	exec("e4", 100<<10)
	chunk("e4", 0, 100<<10, true)
	exec("e5", 10)
	chunk("e5", 0, 5, true)
	exec("e6", 11<<20)
	for _, id := range []string{"e3", "e4", "e5", "e6"} {
		r, _ := s.Result(t, id)
		if r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalRequestMismatch {
			t.Fatalf("%s: %v", id, r)
		}
	}
	// Cancel before the body is complete: never dispatched.
	exec("e7", 10)
	send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: "e7"}}})
	if r, _ := s.Result(t, "e7"); r.GetStatus() != brokerv1.ExecResult_FAILED {
		t.Fatalf("cancelled: %v", r)
	}
	if b.exec.body("e3") != nil || b.exec.body("e7") != nil {
		t.Fatal("a refused or cancelled request was executed")
	}
}

func TestSessionInflightLimit(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	b.exec.block = make(chan struct{})
	s := gw.Session(t)
	for i := range 5 {
		id := string(rune('a' + i))
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: id,
			Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET"}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if r, _ := s.Result(t, "e"); r.GetRefusal() != grant.RefusalRateLimited || r.GetRetryAfterMs() == 0 {
		t.Fatalf("over max_inflight: %v (every rate_limited refusal carries a wait)", r)
	}
	close(b.exec.block)
	for _, id := range []string{"a", "b", "c", "d"} {
		if r, _ := s.Result(t, id); r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("%s: %v", id, r)
		}
	}
}

func TestSessionChangeProposals(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
	rec, err := b.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	// An OAuth app secret put over the tunnel must be sealed to this broker like any credential.
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Change{Change: &brokerv1.ChangeProposal{
		ChangeId: "chg_1", Kind: brokerv1.ChangeProposal_CREDENTIAL, ConnectionId: rec.ID, Slot: brokerlocal.SlotApp,
		Sealed: []byte("sealed"), Number: make([]byte, hpke.NumberSize)}}}); err != nil {
		t.Fatal(err)
	}
	rep := s.Next(t, func(f *brokerv1.BrokerFrame) bool {
		return f.GetState() != nil && len(f.GetState().GetChanges()) > 0 &&
			f.GetState().GetChanges()[len(f.GetState().GetChanges())-1].GetChangeId() == "chg_1"
	}).GetState()
	o := rep.GetChanges()[len(rep.GetChanges())-1]
	if o.GetStatus() != brokerlocal.OutcomeRefused || o.GetCode() != brokerlocal.CodeSealMismatch {
		t.Fatalf("app put over the tunnel: %v", o)
	}
}

// The gateway asks for a record whose change's outcome it lost: the broker answers with what it holds now, the digest of
// which it reported, and that there is none for a connection it doesn't have.
func TestRecordRequest(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
	rec, err := b.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(id string) (obj []byte, none bool) {
		t.Helper()
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_RecordRequest{RecordRequest: &brokerv1.RecordRequest{ConnectionId: id}}}); err != nil {
			t.Fatal(err)
		}
		a := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetRecordAnswer() != nil }).GetRecordAnswer()
		if a.GetConnectionId() != id {
			t.Errorf("answered for %q", a.GetConnectionId())
		}
		if a.GetRecordRevision() == 0 {
			t.Error("the answer has no place")
		}
		return a.GetObject(), a.GetNoConnection()
	}
	want, err := brokerlocal.RecordDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	if obj, none := ask(rec.ID); sha256.Sum256(obj) != want.SHA256 || none {
		t.Error("the record isn't the one whose digest the broker reports")
	}
	if obj, none := ask("con_unknown"); len(obj) != 0 || !none {
		t.Errorf("for an unknown connection: record %x, none %v", obj, none)
	}
}

// The gateway asks for a number before a person's client seals a credential. The answer names the request, and says why there is
// none.
func TestEntryNumberRequest(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
	rec, err := b.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ id, con, code string }{{"req_1", rec.ID, ""}, {"req_2", "con_unknown", brokerlocal.CodeConnectionUnknown}} {
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_EntryNumberRequest{EntryNumberRequest: &brokerv1.EntryNumberRequest{
			RequestId: x.id, ConnectionId: x.con, Slot: "default"}}}); err != nil {
			t.Fatal(err)
		}
		a := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetEntryNumber() != nil }).GetEntryNumber()
		if a.GetRequestId() != x.id || a.GetCode() != x.code || (len(a.GetNumber()) == hpke.NumberSize) != (x.code == "") {
			t.Errorf("%s: %v", x.con, a)
		}
	}
}

func TestKeysetOverTunnel(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil }) // the session is attached
	// A grant names a kid the broker doesn't know: Refresh asks the gateway, which answers with the next keyset.
	doc := gw.NextKeyset(t, time.Now().Add(-time.Minute))
	kid := gw.GrantKey.Kid
	go func() {
		f := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetKeysetRequest() != nil })
		if f.GetKeysetRequest().GetUnknownKid() != kid {
			t.Error("keyset request names another kid")
		}
		_ = s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Keyset{Keyset: &brokerv1.Keyset{Document: doc}}})
	}()
	if !b.keys.Refresh(context.Background(), kid) {
		t.Fatal("the next keyset was not accepted")
	}
	// The previous rotation was 40 days earlier: no alert.
	if a := b.keys.Alerts(); len(a) != 0 {
		t.Fatalf("alerts %v", a)
	}
	// An early rotation is accepted with an alert.
	doc = gw.NextKeyset(t, time.Now())
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Keyset{Keyset: &brokerv1.Keyset{Document: doc}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return hasKey(b.keys.Keyset(), gw.GrantKey.Kid) })
	if a := b.keys.Alerts(); len(a) != 1 || a[0] != tunnel.AlertRotationEarly {
		t.Fatalf("alerts %v", a)
	}
	// The keyset that only drops the previous key after its overlap is no rotation: no second alert.
	doc = gw.PruneKeyset(t, time.Now())
	if err := b.keys.Accept(doc); err != nil {
		t.Fatalf("pruned keyset: %v", err)
	}
	if a := b.keys.Alerts(); len(a) != 0 {
		t.Fatalf("alerts after the pruned keyset %v", a)
	}
	// The keyset survives a restart.
	k2, err := tunnel.NewKeys(b.st, b.joined.TrustBundle, nil)
	if err != nil || !hasKey(k2.Keyset(), gw.GrantKey.Kid) {
		t.Fatal("accepted keyset not persisted")
	}
	// The early rotation is kept locally too, not only in the Health frame that goes to the gateway.
	if la := k2.LocalAlerts(); len(la) != 1 || la[0].Alert != tunnel.AlertRotationEarly || la[0].Seq == 0 {
		t.Fatalf("local alerts %+v", la)
	}
}

// The broker was away while the grant key changed more than once. It says which keyset it has, gets the ones after it in
// their order and goes on when the last one brought the key that the grant names.
func TestKeysetsMissedWhileAway(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil }) // the session is attached
	had := b.keys.Keyset().Seq
	var docs [][]byte
	for range 3 {
		docs = append(docs, gw.NextKeyset(t, time.Now().Add(-time.Minute)))
	}
	go func() {
		f := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetKeysetRequest() != nil })
		if got := f.GetKeysetRequest().GetPinnedSeq(); got != had {
			t.Errorf("the request says keyset %d, want %d", got, had)
		}
		for _, doc := range docs {
			_ = s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Keyset{Keyset: &brokerv1.Keyset{Document: doc}}})
			time.Sleep(50 * time.Millisecond) // the broker has pinned this one and looks, before the next one comes
		}
	}()
	if !b.keys.Refresh(context.Background(), gw.GrantKey.Kid) {
		t.Fatal("the broker didn't follow the keysets to the newest key")
	}
}

// Every keyset the gateway sends reaches the broker's log and OnKeyset (the change log): an accepted one with its
// hashes and alert, a rejected one at most once a minute.
func TestKeysetEventsAreLocal(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	gw.Session(t)
	k, err := tunnel.NewKeys(b.st, b.joined.TrustBundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	var events []tunnel.KeysetEvent
	k.Log = slog.New(slog.NewTextHandler(&logs, nil))
	k.OnKeyset = func(ev tunnel.KeysetEvent) { events = append(events, ev) }
	for range 2 { // the first rotation is on schedule (the bundle's keyset is 40 days old), the second early
		if err := k.Accept(gw.NextKeyset(t, time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if len(events) != 2 || events[0].Alert != "" || !strings.Contains(logs.String(), "grant keyset rotated") {
		t.Fatalf("on-schedule rotation: %+v\n%s", events, logs.String())
	}
	events = events[1:]
	if len(events) != 1 || events[0].Alert != tunnel.AlertRotationEarly || len(events[0].Next) != 32 ||
		len(events[0].Prev) != 32 ||
		!strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), tunnel.AlertRotationEarly) {
		t.Fatalf("early rotation: %+v\n%s", events, logs.String())
	}
	if k.Accept([]byte("not a keyset")) == nil || k.Accept([]byte("not a keyset either")) == nil {
		t.Fatal("a malformed keyset was accepted")
	}
	if len(events) != 2 || events[1].Alert != tunnel.AlertKeysetRejected || events[1].Next != nil ||
		!strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("rejected keysets: %+v\n%s", events, logs.String())
	}
	if la := k.LocalAlerts(); len(la) != 2 || la[1].Alert != tunnel.AlertKeysetRejected {
		t.Fatalf("local alerts %+v", la)
	}
}

// An accepted keyset's change log entry commits with the pin: when it can't be written, the keyset is not pinned.
// Rejected keysets, which a gateway can send at will, never push an early rotation out of the local alerts.
func TestKeysetTraceIsKept(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	gw.Session(t)
	now := time.Now()
	k, err := tunnel.NewKeys(b.st, b.joined.TrustBundle, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	seq := k.Keyset().Seq
	fail := errors.New("change log unavailable")
	var logged []tunnel.KeysetEvent
	k.LogAccepted = func(_ *store.Tx, ev tunnel.KeysetEvent) error {
		if fail != nil {
			return fail
		}
		logged = append(logged, ev)
		return nil
	}
	doc := gw.NextKeyset(t, now)
	if err := k.Accept(doc); !errors.Is(err, fail) || k.Keyset().Seq != seq {
		t.Fatalf("a keyset pinned without its change log entry: %v (seq %d → %d)", err, seq, k.Keyset().Seq)
	}
	fail = nil
	if err := k.Accept(doc); err != nil || len(logged) != 1 || k.Keyset().Seq == seq {
		t.Fatalf("retry: %v %+v", err, logged)
	}
	if err := k.Accept(gw.NextKeyset(t, now)); err != nil || len(logged) != 2 || logged[1].Alert != tunnel.AlertRotationEarly {
		t.Fatalf("early rotation: %v %+v", err, logged)
	}
	for range 40 {
		now = now.Add(time.Minute + time.Second)
		_ = k.Accept([]byte("garbage"))
	}
	la := k.LocalAlerts()
	if len(la) > 32 || !slices.ContainsFunc(la, func(a tunnel.KeysetAlert) bool { return a.Alert == tunnel.AlertRotationEarly }) {
		t.Fatalf("local alerts after 40 rejections: %d, early rotation kept: %v", len(la),
			slices.ContainsFunc(la, func(a tunnel.KeysetAlert) bool { return a.Alert == tunnel.AlertRotationEarly }))
	}
}

func hasKey(ks grant.Keyset, kid string) bool {
	for _, k := range ks.Keys {
		if k.Kid == kid {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestReconnectAndDrain(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	s.Drop()
	s = gw.Session(t)
	if r, _ := s.Exec(t, &brokerv1.ExecRequest{ExecId: "after-drop", Action: &brokerv1.ExecRequest_Http{
		Http: &brokerv1.HttpRequest{Method: "GET"}}}, nil); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatal("no executions after a reconnect")
	}
	// Drain: the running execution finishes and its result is delivered, then the broker reconnects.
	b.exec.block = make(chan struct{})
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: "slow",
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET"}}}}}); err != nil {
		t.Fatal(err)
	}
	<-b.exec.started
	<-b.exec.started
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Drain{Drain: &brokerv1.Drain{DeadlineMs: 5000}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	close(b.exec.block)
	if r, _ := s.Result(t, "slow"); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatal("drain lost an in-flight result")
	}
	gw.Session(t)
}

func TestDropMidExecution(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	b.exec.block = make(chan struct{})
	s := gw.Session(t)
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: "w",
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "POST"}}}}}); err != nil {
		t.Fatal(err)
	}
	<-b.exec.started
	s.Drop()
	gw.Session(t)
	// The execution was not aborted by the drop: it runs to completion (and signs its receipt).
	close(b.exec.block)
	select {
	case id := <-b.exec.done:
		if id != "w" {
			t.Fatal(id)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the execution did not complete after the tunnel dropped")
	}
}

func TestBindingCheckedOnEveryConnection(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	gw.BreakBinding(true)
	s.Drop()
	_, _, d0 := gw.Counts()
	waitFor(t, func() bool { _, _, d := gw.Counts(); return d >= d0+2 })
	if b.client.Connected() {
		t.Fatal("connected to a gateway whose TLS key the pinned identity didn't sign")
	}
	gw.BreakBinding(false)
	gw.Session(t)
}

func TestCertificateRenewal(t *testing.T) {
	gw := tunneltest.Start(t)
	gw.CertLife = 6 * time.Hour // inside the renewal window from the start
	b := newBroker(t, gw)
	s := gw.Session(t)
	if _, renewals, _ := gw.Counts(); renewals != 1 {
		t.Fatalf("renewals %d", renewals)
	}
	if !s.Cert.NotAfter.Equal(b.certs.NotAfter()) {
		t.Fatal("the session did not use the renewed certificate")
	}
}

func TestIdentityFile(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/identity.json"
	id, _ := tunnel.NewIdentity()
	if err := id.Save(context.Background(), p, nil); err != nil {
		t.Fatal(err)
	}
	if err := id.Save(context.Background(), p, nil); err == nil {
		t.Fatal("overwrote an identity")
	}
	got, err := tunnel.LoadIdentity(p)
	if err != nil || got.BrokerID() != id.BrokerID() || !bytes.Equal(got.SealingPublic(), id.SealingPublic()) {
		t.Fatal("round trip")
	}
	if !sas.VerifySealingKey(id.Public(), id.SealingPublic(), id.SealingSignature()) {
		t.Fatal("sealing signature")
	}
}

// Wrapped keys open only for the broker that they are of and with the keyring that wrapped them. Who it is can be read without.
func TestSealedIdentityFile(t *testing.T) {
	ring := func() *localfile.Keyring {
		p := filepath.Join(t.TempDir(), "keyring")
		if err := localfile.Create(p); err != nil {
			t.Fatal(err)
		}
		k, err := localfile.New(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	kr, dir := ring(), t.TempDir()
	file := func(name string) (string, *tunnel.Identity) {
		id, _ := tunnel.NewIdentity()
		p := filepath.Join(dir, name)
		if err := id.Save(t.Context(), p, nil); err != nil {
			t.Fatal(err)
		}
		if changed, err := tunnel.SealIdentityFile(t.Context(), p, kr); err != nil || !changed {
			t.Fatalf("sealing: %v %v", changed, err)
		}
		// What a cut short unseal leaves holds the keys in the clear: sealing again has to remove it.
		if err := id.Save(t.Context(), p+".new", nil); err != nil {
			t.Fatal(err)
		}
		if changed, err := tunnel.SealIdentityFile(t.Context(), p, kr); err != nil || changed {
			t.Fatalf("sealing again: %v %v", changed, err)
		}
		if _, err := os.Lstat(p + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a plain copy is left: %v", err)
		}
		return p, id
	}
	p, id := file("a")
	got, err := tunnel.OpenIdentity(t.Context(), p, kr)
	if err != nil || !got.Signing.Equal(id.Signing) || !got.Sealing.Equal(id.Sealing) {
		t.Fatalf("round trip: %v", err)
	}
	if who, err := tunnel.LoadPublicIdentity(p); err != nil || who.BrokerID() != id.BrokerID() {
		t.Fatalf("who it is: %v", err)
	}
	if _, err := tunnel.LoadIdentity(p); err == nil {
		t.Fatal("opened without the keyring")
	}
	if _, err := tunnel.OpenIdentity(t.Context(), p, ring()); err == nil {
		t.Fatal("opened with another keyring")
	}
	// Another broker's public keys in front of this one's wrapped ones.
	q, _ := file("b")
	var a, b map[string]any
	for path, v := range map[string]*map[string]any{p: &a, q: &b} {
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, v) != nil {
			t.Fatal(err)
		}
	}
	b["wrapped"] = a["wrapped"]
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(q, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.OpenIdentity(t.Context(), q, kr); err == nil {
		t.Fatal("opened one broker's keys as another's")
	}
}

// forgetful wraps with a key that it doesn't keep.
type forgetful struct{ keywrap.KeyWrapper }

func (forgetful) Unwrap(context.Context, keywrap.WrappedKey, []byte) ([]byte, error) {
	return nil, keywrap.ErrNotFound
}

// The identity file is the only copy: one that doesn't open again may not replace it.
func TestSealIdentityReadsBack(t *testing.T) {
	ring, p := filepath.Join(t.TempDir(), "keyring"), filepath.Join(t.TempDir(), "identity")
	if err := localfile.Create(ring); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(ring)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := tunnel.NewIdentity()
	if err := id.Save(t.Context(), p, nil); err != nil {
		t.Fatal(err)
	}
	if changed, err := tunnel.SealIdentityFile(t.Context(), p, forgetful{kr}); err == nil || changed {
		t.Fatalf("replaced by a file that doesn't open: %v %v", changed, err)
	}
	if got, err := tunnel.LoadIdentity(p); err != nil || !got.Signing.Equal(id.Signing) {
		t.Fatalf("the identity is gone: %v", err)
	}
	if _, err := os.Lstat(p + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a copy is left: %v", err)
	}
}

// Executions left running by a dropped session still count toward max_inflight on the next one, and a duplicate
// of a running exec id gets no answer of its own.
func TestInflightSurvivesADrop(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	b.exec.block = make(chan struct{})
	s := gw.Session(t)
	get := func(s *tunneltest.Session, id string) {
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: id,
			Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET"}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		get(s, id)
		<-b.exec.started
	}
	get(s, "a") // duplicate of a running execution
	s.Drop()
	s = gw.Session(t)
	get(s, "e")
	if r, _ := s.Result(t, "e"); r.GetRefusal() != grant.RefusalRateLimited {
		t.Fatalf("over max_inflight after a drop: %v", r)
	}
	close(b.exec.block)
	for range 4 {
		<-b.exec.done
	}
	waitFor(t, func() bool {
		get(s, "f")
		r, _ := s.Result(t, "f")
		return r.GetStatus() == brokerv1.ExecResult_OK
	})
}

// Every tunnel of a broker names the same run, and a broker that starts again on the same store another one: a store
// restored from a backup is told from the one before by that alone.
func TestHelloNamesTheRun(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	first := gw.Session(t).Hello.GetRun()
	gw.DropAll()
	if again := gw.Session(t).Hello.GetRun(); first == "" || again != first {
		t.Errorf("run %q, then %q in the next tunnel", first, again)
	}
	b.stop()
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	started, err := state.New(context.Background(), state.Config{Store: b.st, Manifests: ms, Workspace: b.joined.Workspace,
		BrokerID: b.joined.BrokerID, Sealing: b.id.Sealing, Prober: noProbe{}, Signer: b.id.Signer()})
	if err != nil {
		t.Fatal(err)
	}
	if started.Run() == "" || started.Run() == first {
		t.Errorf("run %q after another start, %q before", started.Run(), first)
	}
}

// A broker that was off for longer than its certificate lives renews it by itself before its next session.
func TestABrokerRenewsAnExpiredCertificate(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newExpiredBroker(t, gw)
	gw.Session(t)
	if b.certs.Expired() {
		t.Fatal("connected with the expired certificate")
	}
	if _, n, _ := gw.Counts(); n != 1 {
		t.Fatalf("%d renewals, want 1", n)
	}
}

// A revoked broker that comes back says on its host that it was revoked and what is left to do, and goes on asking.
func TestARevokedBrokerWithAnExpiredCertificateSaysSo(t *testing.T) {
	gw := tunneltest.Start(t)
	log := &lines{}
	newExpiredBroker(t, gw, func(c *tunnel.Config) {
		gw.Revoke(c.BrokerID)
		c.Log = slog.New(slog.NewTextHandler(log, nil))
	})
	waitFor(t, func() bool { return strings.Count(log.String(), "an admin revoked this broker") > 1 })
	if !strings.Contains(log.String(), "new join token") {
		t.Fatalf("it doesn't say what to do:\n%s", log)
	}
}

// One whose certificate is still in date hears it when its session ends, not only at its next renewal.
// A pool's store can't join again, so it isn't told to.
func TestARevokedBrokerSaysSoAtItsNextSession(t *testing.T) {
	for want, set := range map[string]func(*tunnel.Config){
		"an admin revoked this broker": func(*tunnel.Config) {},
		"an admin revoked this workspace's store": func(c *tunnel.Config) {
			if c.Certificates != nil { // newBrokerStore looks at what the options set
				c.Certificates.ForStore()
			}
		},
	} {
		t.Run(want, func(t *testing.T) {
			gw := tunneltest.Start(t)
			log := &lines{}
			b := newBroker(t, gw, func(c *tunnel.Config) { c.Log = slog.New(slog.NewTextHandler(log, nil)); set(c) })
			gw.Session(t)
			gw.Revoke(b.joined.BrokerID)
			gw.DropAll()
			waitFor(t, func() bool { return strings.Contains(log.String(), want) })
		})
	}
}

// A gateway may refuse a broker before its Hello is written, and the send that fails then has no reason. The log has it all
// the same; without one, it doesn't make one up, and the broker goes on asking.
func TestARefusalBeforeTheHelloIsLoggedWithItsReason(t *testing.T) {
	for name, c := range map[string]struct {
		refuse func(gw *tunneltest.Gateway, brokerID string)
		want   string
	}{
		"revoked":          {(*tunneltest.Gateway).Revoke, "an admin revoked this broker"},
		"without a reason": {func(gw *tunneltest.Gateway, _ string) { gw.HangUp() }, "tunnel: connect: "},
	} {
		t.Run(name, func(t *testing.T) {
			gw := tunneltest.Start(t)
			log := &lines{}
			newBroker(t, gw, func(cfg *tunnel.Config) {
				c.refuse(gw, cfg.BrokerID)
				cfg.Gateway = gateway(gw)
				cfg.Gateway.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := new(net.Dialer).DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return tunneltest.LateHello(c), nil
				}
				cfg.Log = slog.New(slog.NewTextHandler(log, nil))
			})
			waitFor(t, func() bool { return strings.Count(log.String(), "tunnel: disconnected") >= 3 })
			for _, l := range strings.Split(strings.TrimSpace(log.String()), "\n") {
				if !strings.Contains(l, c.want) || strings.Contains(l, "tunnel: send") {
					t.Errorf("%s\nwant %q", l, c.want)
				}
			}
		})
	}
}

// The clock was ahead when the certificate was renewed, so it begins at that date. Once the clock is right the broker asks
// for a new one, and takes it although it ends earlier.
func TestACertificateFromAClockThatWasAheadIsRenewed(t *testing.T) {
	gw := tunneltest.Start(t)
	id, joined := join(t, gw)
	ahead := 20 * 24 * time.Hour
	certs, err := tunnel.NewCertificates(id, joined.Certificate, gw.BrokerCA(), nil, func() time.Time { return time.Now().Add(ahead) })
	if err != nil {
		t.Fatal(err)
	}
	mtls := gateway(gw)
	mtls.Certificate = certs.Current
	gw.Ahead = ahead
	if err := certs.Renew(t.Context(), mtls); err != nil {
		t.Fatal(err)
	}
	if !certs.Current().Leaf.NotBefore.After(time.Now()) {
		t.Fatal("the certificate doesn't begin at the wrong date")
	}
	gw.Ahead, ahead = 0, 0
	if err := certs.Renew(t.Context(), mtls); err != nil {
		t.Fatal(err)
	}
	if c := certs.Current().Leaf; c.NotBefore.After(time.Now()) || certs.Due() {
		t.Errorf("the broker still has a certificate from %s to %s", c.NotBefore, c.NotAfter)
	}
}

type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *lines) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestALiveQuestionEndingUsesOneHealthReport(t *testing.T) {
	gw := tunneltest.Start(t)
	endings := make(chan *brokerv1.ServiceQuestionEnd, 1)
	b := newBroker(t, gw, func(c *tunnel.Config) { c.ServiceQuestionEnds = endings })
	session := gw.Session(t)
	session.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
	notice := &brokerv1.ServiceQuestionEnd{Continuation: strings.Repeat("12", 16), Reason: brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED}
	endings <- notice
	got := session.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetHealth().GetServiceQuestionEnd() != nil }).GetHealth().GetServiceQuestionEnd()
	if got.GetContinuation() != notice.GetContinuation() || got.GetReason() != notice.GetReason() || session.Hello.GetRun() != b.state.Run() {
		t.Fatal("live question ending lost its run or exact identifier")
	}
}

func TestAGivenUpLiveQuestionReachesTheExecutor(t *testing.T) {
	gw := tunneltest.Start(t)
	dropped := make(chan string, 1)
	newBroker(t, gw, func(c *tunnel.Config) { c.DropServiceQuestion = func(id string) { dropped <- id } })
	session := gw.Session(t)
	if err := session.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_ServiceQuestionDrop{ServiceQuestionDrop: &brokerv1.ServiceQuestionDrop{Continuation: "question"}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-dropped:
		if id != "question" {
			t.Fatal("another question was dropped", id)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the drop was not handed on")
	}
}
