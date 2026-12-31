package tunnel_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/store/storetest"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch/watchfake"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// noProbe is a prober for tests that never store a credential.
type noProbe struct{}

func (noProbe) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{}, context.Canceled
}

// scripted is an executor whose answer a test sets: by default it echoes the request body with status 200.
type scripted struct {
	mu      sync.Mutex
	calls   []string
	bodies  map[string][]byte
	replies map[string][]byte // exec id → the response body to answer with instead of the echo
	block   chan struct{}     // if set, executions wait for it
	started chan string
	done    chan string
}

func newScripted() *scripted {
	return &scripted{bodies: map[string][]byte{}, replies: map[string][]byte{}, started: make(chan string, 64), done: make(chan string, 64)}
}

func (s *scripted) Exec(ctx context.Context, req *brokerv1.ExecRequest, body []byte) verify.Result {
	s.mu.Lock()
	s.calls = append(s.calls, req.GetExecId())
	s.bodies[req.GetExecId()] = append([]byte(nil), body...)
	block := s.block
	if r, ok := s.replies[req.GetExecId()]; ok {
		body = r
	}
	s.mu.Unlock()
	s.started <- req.GetExecId()
	if block != nil {
		<-block
	}
	defer func() { s.done <- req.GetExecId() }()
	return verify.Result{Frame: &brokerv1.ExecResult{ExecId: req.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body))}}, Body: body}
}

// reply sets the response body of execution id.
func (s *scripted) reply(id string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies[id] = body
}

func (s *scripted) body(id string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bodies[id]
}

// broker is a joined broker with a tunnel client to a test gateway.
type broker struct {
	t      *testing.T
	gw     *tunneltest.Gateway
	id     *tunnel.Identity
	joined *tunnel.Joined
	st     *store.Store
	state  *state.State
	keys   *tunnel.Keys
	certs  *tunnel.Certificates
	exec   *scripted
	client *tunnel.Client
	cancel context.CancelFunc
	done   chan error
}

func gateway(gw *tunneltest.Gateway) *tunnel.Gateway {
	return &tunnel.Gateway{URL: gw.URL, GID: gw.GID, RootCAs: gw.RootCAs()}
}

// join enrols a new broker identity with the test gateway.
func join(t *testing.T, gw *tunneltest.Gateway) (*tunnel.Identity, *tunnel.Joined) {
	t.Helper()
	id, err := tunnel.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	j := &tunnel.Join{Gateway: gateway(gw), ID: id, Token: tunneltest.JoinToken, TrustBundleHash: gw.TrustBundleHash,
		Version: "0.0.0-test", Poll: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := j.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return id, res
}

type brokerOpt func(*tunnel.Config)

// newBroker joins and starts the tunnel client.
func newBroker(t *testing.T, gw *tunneltest.Gateway, opts ...brokerOpt) *broker {
	t.Helper()
	return newBrokerStore(t, gw, nil, opts...)
}

// newBrokerStore lets a test change how the store is opened.
func newBrokerStore(t *testing.T, gw *tunneltest.Gateway, edit func(*store.Options), opts ...brokerOpt) *broker {
	t.Helper()
	id, joined := join(t, gw)
	return startBroker(t, gw, id, joined, edit, opts...)
}

// newExpiredBroker joins, and starts only when the certificate from the join has expired.
func newExpiredBroker(t *testing.T, gw *tunneltest.Gateway, opts ...brokerOpt) *broker {
	t.Helper()
	id, joined := join(t, gw)
	der, err := gw.Expired(joined.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	joined.Certificate = der
	return startBroker(t, gw, id, joined, nil, opts...)
}

func startBroker(t *testing.T, gw *tunneltest.Gateway, id *tunnel.Identity, joined *tunnel.Joined, edit func(*store.Options), opts ...brokerOpt) *broker {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	so := store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: joined.Workspace, BrokerGroup: joined.Group}
	if edit != nil {
		edit(&so)
	}
	st, err := store.Open(ctx, so)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if so.Enrolment != nil {
		if err := st.CatchUp(ctx, store.Standing{}, false); err != nil {
			t.Fatal(err)
		}
	}
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	// A broker with a watch scheduler has a SourceStore too (NewClient refuses one without the other).
	var probe tunnel.Config
	for _, o := range opts {
		o(&probe)
	}
	sc := state.Config{Store: st, Manifests: ms, Workspace: joined.Workspace, BrokerID: joined.BrokerID,
		Sealing: id.Sealing, Prober: noProbe{}, Signer: id.Signer(), Limits: storetest.Limits(t, st, kr)}
	if probe.Watch != nil {
		sc.Sources = watchfake.NewSources()
	}
	s, err := state.New(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PinTrustBundle(joined.TrustBundle); err != nil {
		t.Fatal(err)
	}
	keys, err := tunnel.NewKeys(st, joined.TrustBundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := tunnel.NewCertificates(id, joined.Certificate, gw.BrokerCA(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &broker{t: t, gw: gw, id: id, joined: joined, st: st, state: s, keys: keys, certs: certs, exec: newScripted()}
	cfg := tunnel.Config{Gateway: gateway(gw), Certificates: certs, Exec: b.exec, State: s, Keys: keys,
		BrokerID: joined.BrokerID, Version: "0.0.0-test", MaxInflight: 4, MinBackoff: 10 * time.Millisecond,
		MaxBackoff: 50 * time.Millisecond, HealthInterval: time.Hour}
	for _, o := range opts {
		o(&cfg)
	}
	b.client, err = tunnel.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	b.cancel = cancel
	b.done = make(chan error, 1)
	go func() { b.done <- b.client.Run(rctx) }()
	t.Cleanup(b.stop)
	return b
}

func (b *broker) stop() {
	if b.cancel == nil {
		return
	}
	b.cancel()
	b.cancel = nil
	select {
	case err := <-b.done:
		if !errors.Is(err, context.Canceled) {
			b.t.Error(err)
		}
	case <-time.After(10 * time.Second):
		b.t.Error("tunnel client did not stop")
	}
}
