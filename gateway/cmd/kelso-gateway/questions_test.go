package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/pkg/sas"
)

// A live question ends over the tunnel in both directions, through what serve wires: the broker's notice and its new run
// close the approval, and a request the agent cancels frees the question at its broker.
func TestALiveQuestionEndsOverTheTunnel(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	ctx := t.Context()
	g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	wsp := g.cfg.Workspace
	if err := g.hub.Prepare(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	broker := joinTunnel(t, g, wsp)
	const con = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	team.New(t, db).Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		SELECT workspace_id, $2, 'github', 'github', 1, id, 'active', 'tunnel' FROM broker_groups WHERE workspace_id = $1 LIMIT 1`, string(wsp), con)

	owner := core.PrincipalID(ids.New(ids.PrefixUser))
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	p := core.Principal{Workspace: wsp, ID: agent, Kind: ids.KindAgent, Level: core.LevelStandard, Scopes: []string{core.ScopeOpsWrite},
		Chain: core.Chain{IDs: []core.PrincipalID{owner, agent}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	hold := func(run int64, continuation string) core.ApprovalID {
		t.Helper()
		input := json.RawMessage(`{"body":"` + continuation[:2] + `"}`)
		dh, err := grant.DescriptorHash(string(wsp), con, "github.issue.comment.create@1", input)
		if err != nil {
			t.Fatal(err)
		}
		a, err := g.approve.Hold(ctx, core.HoldRequest{Origin: core.CameBy(con, p.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte(dh),
			Descriptor: core.Descriptor{Workspace: wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p, Now: time.Now(),
				Connection: core.ConnectionRef{ID: con, Label: "github", Connector: "github", Scope: "shared"},
				Op:         &core.OpRef{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 3}},
			Decision: core.Decision{Outcome: core.OutcomeAsk}, N: 1, Summary: "The service asks for a person's response", Input: input,
			Service: &core.ServiceHold{Payload: []byte(`{}`), Question: core.ServiceQuestion{Broker: broker.id, Run: run, Slot: "default", Pending: mcpwire.Pending{
				V: 1, Continuation: continuation, QuestionDigest: strings.Repeat("34", 32), Deadline: time.Now().Add(time.Hour).UnixMilli(), Live: true,
				Questions: []mcpwire.Question{{Message: "Allow this?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	ended := func(what string, id core.ApprovalID) {
		t.Helper()
		if a, err := g.approve.Get(ctx, wsp, id); err != nil || a.Status != core.ApprovalUnknown {
			t.Fatal(what, "left its question open:", a.Status, err)
		}
	}

	session := broker.connect(t, "first")
	noticed, left := strings.Repeat("12", 16), strings.Repeat("56", 16)
	first, second := hold(1, noticed), hold(1, left)
	session.send(t, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{
		ServiceQuestionEnd: &brokerv1.ServiceQuestionEnd{Continuation: noticed, Reason: brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED}}}})
	// The gateway reads a session's frames in order: its answer to this one comes after the notice.
	session.send(t, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_StoreGet{StoreGet: &brokerv1.StoreGet{RequestId: "after"}}})
	session.next(t, func(f *brokerv1.GatewayFrame) bool { return f.GetStore().GetRequestId() == "after" })
	ended("the notice", first)
	if a, err := g.approve.Get(ctx, wsp, second); err != nil || a.Status != core.ApprovalPending {
		t.Fatal("the notice ended another question", a.Status, err)
	}

	session = broker.connect(t, "second") // its Welcome comes after the old run's questions
	ended("the new run", second)

	dropped := strings.Repeat("78", 16)
	if _, err := g.approve.Cancel(ctx, p, hold(2, dropped), ""); err != nil {
		t.Fatal(err)
	}
	_ = g.calls.MaintainServiceQuestions(ctx, wsp) // the held calls of this test can't be opened, which is how they end
	for got := ""; got != dropped; {
		got = session.next(t, func(f *brokerv1.GatewayFrame) bool { return f.GetServiceQuestionDrop() != nil }).GetServiceQuestionDrop().GetContinuation()
		if got == noticed || got == left {
			t.Fatal("the new run was told to drop an old run's question")
		}
	}
}

// tunnelBroker is the broker side of a tunnel to an assembled gateway.
type tunnelBroker struct {
	id   core.BrokerID
	srv  *httptest.Server
	cert tls.Certificate
}

type tunnelSession struct {
	*connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame]
}

func joinTunnel(t *testing.T, g *gateway, wsp core.WorkspaceID) *tunnelBroker {
	t.Helper()
	ctx := t.Context()
	ca, err := g.hub.CA(ctx, wsp)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srv := httptest.NewUnstartedServer(g.handler)
	srv.EnableHTTP2 = true
	own := httptest.NewTLSServer(nil) // for its certificate: VerifyClients needs the config the server uses
	own.Close()
	srv.TLS = &tls.Config{ClientCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, Certificates: own.TLS.Certificates}
	g.hub.VerifyClients(srv.TLS)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Cleanup(srv.CloseClientConnections)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealing, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &tunnelBroker{id: core.BrokerID(grant.BrokerID(pub)), srv: srv}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: string(b.id)}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	token, err := g.hub.NewJoinToken(ctx, wsp, "default", "usr_test", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	sp := sealing.PublicKey().Bytes()
	register := func() *brokerv1.RegisterResult {
		t.Helper()
		r, err := b.client().Register(ctx, connect.NewRequest(&brokerv1.RegisterRequest{JoinToken: token.Token, IdentityPub: pub, SealingPub: sp,
			Csr: csr, Version: "1.0.0", SealingPubSig: ed25519.Sign(priv, sas.SealingKeyMessage(sp))}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	if register().GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			return q.BrokerApprove(ctx, "usr_test", time.Now(), string(wsp), string(b.id))
		}); err != nil {
			t.Fatal(err)
		}
	}
	der := register().GetCertificate()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	b.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	return b
}

func (b *tunnelBroker) client() brokerv1connect.TunnelClient {
	tr := b.srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	if b.cert.Leaf != nil {
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &b.cert, nil }
	}
	return brokerv1connect.NewTunnelClient(&http.Client{Transport: tr}, b.srv.URL, connect.WithGRPC())
}

// connect opens a session of the broker's start run and waits for its Welcome.
func (b *tunnelBroker) connect(t *testing.T, run string) *tunnelSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	s := &tunnelSession{b.client().Connect(ctx)}
	t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	s.send(t, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: string(b.id), Version: "1.0.0",
		ProtocolVersions: []uint32{1}, MaxInflight: 8, Run: run, ServiceQuestions: 1}}})
	s.next(t, func(f *brokerv1.GatewayFrame) bool { return f.GetWelcome() != nil })
	return s
}

func (s *tunnelSession) send(t *testing.T, f *brokerv1.BrokerFrame) {
	t.Helper()
	if err := s.Send(f); err != nil {
		t.Fatal(err)
	}
}

func (s *tunnelSession) next(t *testing.T, match func(*brokerv1.GatewayFrame) bool) *brokerv1.GatewayFrame {
	t.Helper()
	for {
		f, err := s.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if match(f) {
			return f
		}
	}
}
