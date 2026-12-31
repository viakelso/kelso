package state_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	conA      = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	conB      = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	conC      = "con_cccccccccccccccccccccccccc"
)

// The broker identity key: a fixed test key, whose broker id is broker.
var (
	idPriv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	idPub  = idPriv.Public().(ed25519.PublicKey)
	broker = grant.BrokerID(idPub)
	idSign = cose.Ed25519Signer{Kid: broker, Priv: idPriv}
)

// fakeProber answers identity probes from a table: secret → account id. Unknown secrets fail like a 401.
type fakeProber struct {
	mu       sync.Mutex
	accounts map[string]string
	earlier  map[string]string // account → the id it had before the manifest's stable_id
	actsAs   map[string]string // account → the id rules name it by (account.acts_as_fixed)
	calls    int
	// hold, when set, makes a probe signal entered and then wait for release (a slow upstream).
	hold    bool
	entered chan struct{}
	release chan struct{}
	during  func()   // runs inside a probe: what happens elsewhere meanwhile
	hosts   []string // the host of each probe's default fence
}

func (p *fakeProber) set(secret, account string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accounts[secret] = account
}

func (p *fakeProber) Probe(_ context.Context, req state.ProbeRequest) (state.Account, error) {
	p.mu.Lock()
	if f := req.Record.Fence[brokerlocal.SlotDefault]; len(f) > 0 {
		p.hosts = append(p.hosts, f[0].Host)
	}
	if during := p.during; during != nil {
		p.during = nil
		p.mu.Unlock()
		during()
		p.mu.Lock()
	}
	if p.hold {
		entered, release := p.entered, p.release
		p.mu.Unlock()
		entered <- struct{}{}
		<-release
		p.mu.Lock()
	}
	defer p.mu.Unlock()
	p.calls++
	if target, ok := strings.CutPrefix(string(req.Credential.SecretUnsent()), "unreachable:"); ok {
		return state.Account{}, &state.Unreachable{Target: target, Cause: "connect timeout"}
	}
	id, ok := p.accounts[string(req.Credential.SecretUnsent())]
	if !ok {
		return state.Account{}, errors.New("probe: 401")
	}
	return state.Account{ID: id, Label: "user-" + id, Earlier: p.earlier[id],
		ActsAs: p.actsAs[id], ActsAsFixed: p.actsAs[id] != ""}, nil
}

type env struct {
	t       testing.TB
	st      *state.State
	store   *store.Store
	noList  bool // the host's list can't be read
	prober  *fakeProber
	sealing *ecdh.PrivateKey
	clock   *testkit.Clock
	ms      *state.Manifests
}

// configManifest is the github test manifest with a fence that takes config (a self-hosted host).
func configManifest(t testing.TB) []byte {
	t.Helper()
	m, err := fakes.Manifest(fakes.ServiceGitHub)
	if err != nil {
		t.Fatal(err)
	}
	m.ID = "ghes"
	for i := range m.Ops {
		m.Ops[i].ID = "ghes" + m.Ops[i].ID[len("github"):]
	}
	m.Fence = map[string][]string{"default": {"https://{config.host}/api/v3/"}}
	m.Config = []manifest.ConfigField{{Name: "host", Pattern: `^[a-z0-9.-]+$`, WellKnown: []string{"*.ghe.com"}}}
	m.Auth.Variants = m.Auth.Variants[1:] // no OAuth
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// socketManifest is the github test manifest with a socket-mode stream whose app-level token has its own slot,
// "stream" (state.SocketSlot), as Slack's has.
func socketManifest(t testing.TB) []byte {
	t.Helper()
	m, err := fakes.Manifest(fakes.ServiceGitHub)
	if err != nil {
		t.Fatal(err)
	}
	m.ID = "ghsock"
	for i := range m.Ops {
		m.Ops[i].ID = "ghsock" + m.Ops[i].ID[len("github"):]
	}
	m.Fence[brokerlocal.SlotStream] = m.Fence[brokerlocal.SlotDefault]
	m.Streams = []manifest.Stream{{Kind: "ghsock.socket_mode", Mechanism: manifest.StreamSocketMode, Slot: brokerlocal.SlotStream,
		Connect: &manifest.StreamConnect{Method: "POST", Path: "/apps.connections.open", URLPointer: "/url"},
		Ack:     "/envelope_id", ReconcileS: 300, Targets: map[string]string{"repo": "/payload/repo"}}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// configManifestV2 is ghes major 2, whose API moved to the api. subdomain of the configured host: an upgrade moves
// its connections to another instance.
func configManifestV2(t testing.TB) []byte {
	t.Helper()
	var m manifest.Manifest
	if err := json.Unmarshal(configManifest(t), &m); err != nil {
		t.Fatal(err)
	}
	m.Version = "2.0.0"
	m.Fence = map[string][]string{"default": {"https://api.{config.host}/v3/"}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testManifests(t testing.TB) *state.Manifests {
	t.Helper()
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		b, err := fakes.ManifestJSON(id)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	src = append(src, state.ManifestSource{JSON: configManifest(t)})
	src = append(src, state.ManifestSource{JSON: configManifestV2(t)})
	src = append(src, state.ManifestSource{JSON: socketManifest(t)})
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func newEnv(t testing.TB, opts ...func(*state.Config)) *env {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	st, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr,
		Workspace: workspace, BrokerGroup: group, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sk, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProber{accounts: map[string]string{}}
	ms := testManifests(t)
	cfg := state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: broker, Sealing: sk, Prober: p,
		Signer: idSign, Now: clock.Now}
	for _, o := range opts {
		o(&cfg)
	}
	s, err := state.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, st: s, store: cfg.Store, prober: p, sealing: sk, clock: clock, ms: ms}
}

// githubRecord is a CREATE proposal for a github connection with the derived fence and slots.
func (e *env) githubRecord(id string, c brokerlocal.Ceiling) brokerlocal.ConnectionRecord {
	e.t.Helper()
	m, ok := e.ms.Get("github", 1)
	if !ok {
		e.t.Fatal("no github manifest")
	}
	fence, err := manifest.ResolveFence(m.Manifest, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return brokerlocal.ConnectionRecord{V: 1, ID: id, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: fence, Slots: manifest.Slots(m.Manifest), Scope: brokerlocal.ScopeShared, Ceiling: c,
		Status: brokerlocal.StatusActive}
}

func wide() brokerlocal.Ceiling {
	return brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierAllow, Rate: brokerlocal.Rate{RPS: 100, Burst: 100, Concurrency: 50}}
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := brokerlocal.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var changeN atomic.Int64

func changeID() string { return fmt.Sprintf("chg_%06d", changeN.Add(1)) }

func (e *env) create(rec brokerlocal.ConnectionRecord) *brokerv1.ChangeOutcome {
	e.t.Helper()
	return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCreate,
		ConnectionId: rec.ID, Object: marshal(e.t, rec)})
}

func (e *env) narrow(rec brokerlocal.ConnectionRecord) *brokerv1.ChangeOutcome {
	e.t.Helper()
	return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindNarrow,
		ConnectionId: rec.ID, Object: marshal(e.t, rec)})
}

// numberedEntry is a credential sealed with a number of the broker.
type numberedEntry struct {
	slot           string
	number, sealed []byte
}

func (n numberedEntry) change(id, con, slot string) *brokerv1.ChangeProposal {
	return &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential, ConnectionId: con, Slot: slot, Sealed: n.sealed, Number: n.number}
}

// seal seals a secret to the broker for a connection and slot at the destination the connection has now, as the CLI
// does. Where the broker gives no number it makes one up.
func (e *env) seal(con, slot, secret string) numberedEntry {
	e.t.Helper()
	n, err := e.st.EntryNumber(con, slot)
	if err != nil {
		n = make([]byte, hpke.NumberSize)
	}
	return e.sealWith(n, con, slot, secret)
}

func (e *env) sealWith(number []byte, con, slot, secret string) numberedEntry {
	e.t.Helper()
	rec, _, err := e.st.Record(con)
	if err != nil {
		e.t.Fatal(err)
	}
	b, err := hpke.SealEntry(e.sealing.PublicKey().Bytes(), number, workspace, broker, con, slot, e.st.Destination(rec), []byte(secret))
	if err != nil {
		e.t.Fatal(err)
	}
	return numberedEntry{slot: slot, number: number, sealed: b}
}

func expectOutcome(t *testing.T, o *brokerv1.ChangeOutcome, status, code string) {
	t.Helper()
	if o == nil {
		t.Fatalf("no outcome, want %s %s", status, code)
	}
	if o.GetStatus() != status || o.GetCode() != code {
		t.Fatalf("outcome %s/%s, want %s/%s", o.GetStatus(), o.GetCode(), status, code)
	}
}

func (p *fakeProber) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}
