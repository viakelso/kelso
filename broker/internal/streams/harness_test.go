package streams_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/netguard"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrA      = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// gateway is the session's Sender: it records every frame and acks each batch (unless held).
type gateway struct {
	mu        sync.Mutex
	hold      bool            // don't ack
	holdSrc   map[string]bool // don't ack these sources' batches
	batches   []*brokerv1.WatchBatch
	summaries []*brokerv1.PollSummary
	statuses  []*brokerv1.SourceStatus
	shares    []*brokerv1.BudgetShare
	acked     map[*brokerv1.WatchBatch]bool
	arrived   map[string]time.Time // batch "<src>/<seq>" → wall time it arrived
}

func (g *gateway) SendWatchBatch(b *brokerv1.WatchBatch) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.batches = append(g.batches, b)
	if g.arrived == nil {
		g.arrived = map[string]time.Time{}
	}
	g.arrived[fmt.Sprintf("%s/%d", b.GetSourceId(), b.GetSeq())] = time.Now()
	return nil
}

func (g *gateway) SendPollSummary(p *brokerv1.PollSummary) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.summaries = append(g.summaries, p)
	return nil
}

func (g *gateway) SendSourceStatus(st *brokerv1.SourceStatus) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.statuses = append(g.statuses, st)
	return nil
}

func (g *gateway) SendBudgetShare(b *brokerv1.BudgetShare) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shares = append(g.shares, b)
	return nil
}

// budgetShares is the last BudgetShare the session sent per connection.
func (g *gateway) budgetShares() map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]string{}
	for _, b := range g.shares {
		out[b.GetConnectionId()] = b.GetShare()
	}
	return out
}

func (g *gateway) setHold(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hold = on
}

func (g *gateway) pendingAcks() []*brokerv1.WatchAck {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hold {
		return nil
	}
	if g.acked == nil {
		g.acked = map[*brokerv1.WatchBatch]bool{}
	}
	var out []*brokerv1.WatchAck
	for _, b := range g.batches {
		if g.acked[b] || g.holdSrc[b.GetSourceId()] {
			continue
		}
		g.acked[b] = true
		out = append(out, &brokerv1.WatchAck{SourceId: b.GetSourceId(), Seq: b.GetSeq(), Epoch: b.GetEpoch()})
	}
	return out
}

func (g *gateway) received() ([]*brokerv1.WatchBatch, []*brokerv1.SourceStatus) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.batches), slices.Clone(g.statuses)
}

// prober pins each credential's account without calling out: a Telegram token's bot id, a Slack token's team and
// user as auth.test names them, else one account per connector (connections of one connector share it, as two
// credentials of one Slack app would).
type prober struct{}

// slackAccounts are the Slack fake's tokens' accounts ("<team>:<user>", the manifest's account id).
var slackAccounts = map[string]string{
	fakes.SlackBotToken:      fakes.SlackTeamID + ":" + fakes.SlackBotUserID,
	fakes.SlackUserViewToken: fakes.SlackTeamID + ":" + fakes.SlackUserID,
	fakes.SlackPeerViewToken: fakes.SlackTeamID + ":" + fakes.SlackPeerID,
}

func (prober) Probe(_ context.Context, r state.ProbeRequest) (state.Account, error) {
	if r.Manifest.ID == "telegram" {
		id, _, _ := strings.Cut(string(r.Credential.SecretUnsent()), ":")
		return state.Account{ID: id}, nil
	}
	if r.Manifest.ID == "slack" {
		if id, ok := slackAccounts[string(r.Credential.SecretUnsent())]; ok {
			return state.Account{ID: id}, nil
		}
		return state.Account{ID: slackAccounts[fakes.SlackBotToken]}, nil // a bot token a test rotated to
	}
	return state.Account{ID: "acct-" + r.Manifest.ID}, nil
}

// harness is a broker without a tunnel: the real store, state, outbound, receipt log, scheduler and stream host,
// against the conformance fakes on loopback, on the fakes' clock.
type harness struct {
	streamOptions []func(*streams.Config)
	t             testing.TB
	env           *fakes.Env
	gw            *gateway
	st            *store.Store
	state         *state.State
	srcs          *watch.Sources
	sch           *watch.PollScheduler
	host          *streams.Host
	out           *outbound.Outbound
	guard         *streams.Guard
	keys          *ratekey.Keys
	rl            *receipts.Log
	idPub         ed25519.PublicKey
	// consumer is whom the next sources are for.
	consumer     string
	withoutAgent bool // the use of the sources it proposes
	proposed     map[string]brokerlocal.SourceRecord
	cancel       context.CancelFunc
	done         chan struct{}
}

func newHarness(t testing.TB, options ...func(*streams.Config)) *harness {
	t.Helper()
	env := fakes.Start(t)
	env.Clock.Advance(10 * time.Minute) // past the fixtures, so scripted changes are the newest
	h := &harness{t: t, env: env, gw: &gateway{}, streamOptions: options}
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h.idPub = pub
	signer := cose.Ed25519Signer{Kid: grant.BrokerID(pub), Priv: priv}
	ctx := context.Background()
	if h.st, err = store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: group, Now: env.Clock.Now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.Close() })
	resolve := netguard.StaticResolver{}
	var hosts []string
	for host := range env.Resolve {
		resolve[host] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		hosts = append(hosts, host)
	}
	d := &netguard.Dialer{Resolver: resolve, AllowPrivate: hosts,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, env.Addr)
		}}
	if h.out, err = outbound.New(outbound.Config{Dialer: d, RootCAs: env.CA.Pool, UserAgent: "kelso-broker/test", Now: env.Clock.Now}, h.st); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.out.CloseIdle)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	h.srcs = watch.NewSources(ms, env.Clock)
	if h.state, err = state.New(ctx, state.Config{Store: h.st, Manifests: ms, Workspace: workspace, BrokerID: signer.Kid,
		Prober: prober{}, Signer: signer, Now: env.Clock.Now, Sources: h.srcs}); err != nil {
		t.Fatal(err)
	}
	h.out.SetPermits(h.state)
	if h.rl, err = receipts.New(h.st, signer, receipts.Options{Now: env.Clock.Now}); err != nil {
		t.Fatal(err)
	}
	h.keys = ratekey.New(h.state)
	h.start()
	h.srcs.OnChange(func(ch []brokerlocal.SourceRecord) {
		h.sch.Sources(ch)
		h.host.Changed(ch)
	})
	t.Cleanup(h.stop)
	return h
}

// start runs a scheduler and a host over the stored state. After stop it is the broker's next start: only what is stored is left.
func (h *harness) start() {
	h.t.Helper()
	t, env := h.t, h.env
	var err error
	if h.sch, err = watch.NewScheduler(watch.Config{State: h.state, Sources: h.srcs, Outbound: h.out,
		Scanner: leakscan.Scanner{}, Receipts: h.rl, Clock: env.Clock, Keys: h.keys, Rand: func() float64 { return 0.5 }}); err != nil {
		t.Fatal(err)
	}
	h.guard = streams.NewGuard(h.out)
	streamConfig := streams.Config{State: h.state, Sources: h.srcs, Scheduler: h.sch, Emitter: h.sch.Emitter(),
		Summaries: h.sch.Summaries(), Outbound: h.out, Scanner: leakscan.Scanner{}, Receipts: h.rl, Guard: h.guard,
		Clock: env.Clock, Rand: func() float64 { return 0.5 }}
	for _, option := range h.streamOptions {
		option(&streamConfig)
	}
	if h.host, err = streams.New(streamConfig); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(context.Background())
	h.cancel, h.done = cancel, make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = h.sch.Run(rctx) }()
	go func() { defer wg.Done(); _ = h.host.Run(rctx) }()
	go func() { // the gateway's acks
		defer wg.Done()
		for rctx.Err() == nil {
			for _, a := range h.gw.pendingAcks() {
				h.sch.Ack(a)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	done := h.done
	go func() { wg.Wait(); close(done) }()
	h.sch.Connected(h.gw)
}

func (h *harness) stop() {
	if h.cancel != nil {
		h.cancel()
		<-h.done
		h.cancel = nil
	}
}

// connection adds a connection of a connector with credentials by slot.
func (h *harness) connection(connector string, config map[string]string, ops []string, creds map[string]string) string {
	h.t.Helper()
	ctx := context.Background()
	ceil := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: ops, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4}}
	rec, err := h.state.LocalAddConnection(ctx, state.LocalConnection{Connector: connector, Major: 1, Config: config,
		Ceiling: &ceil, AllowSharedAccount: true})
	if err != nil {
		h.t.Fatal(err)
	}
	for _, slot := range []string{"default", "stream"} {
		tok, ok := creds[slot]
		if !ok {
			continue
		}
		if _, err := h.state.LocalSetCredential(ctx, state.Commit{Connection: rec.ID, Slot: slot, Kind: store.KindToken,
			Secret: []byte(tok)}); err != nil {
			h.t.Fatalf("credential %s: %v", slot, err)
		}
	}
	return rec.ID
}

var srcSeq int

// source proposes a source over the state, as the tunnel's SOURCE proposal does, and returns its id.
func (h *harness) source(con, kind string, args map[string]any) string {
	h.t.Helper()
	return h.sourceAs(con, kind, args, usrA)
}

// sourceAs is source with a root principal.
func (h *harness) sourceAs(con, kind string, args map[string]any, root string) string {
	h.t.Helper()
	return h.sourceAt(con, kind, args, root, 0, brokerlocal.Cadence{})
}

// sourceAt is sourceAs at a latency cap and cadence, as a gateway gives a watch with a looser max_latency_s
// (events.cadence); capS 0 is the default below.
func (h *harness) sourceAt(con, kind string, args map[string]any, root string, capS int, cad brokerlocal.Cadence) string {
	h.t.Helper()
	srcSeq++
	b, err := brokerlocal.Marshal(args)
	if err != nil {
		h.t.Fatal(err)
	}
	// max_s 30 is what a gateway on the manifests before the headroom change proposes (slack and mattermost now
	// say 24): the broker still applies it (watch Sources.check).
	rec := brokerlocal.SourceRecord{V: 1, ID: fmt.Sprintf("src_%026d", srcSeq), Con: con, Kind: kind, Args: b,
		Cadence: brokerlocal.Cadence{MinS: 10, MaxS: 30}, CapS: 30, Root: root, Consumer: h.consumer, WithoutAgent: h.withoutAgent,
		Exp: uint64(h.env.Clock.Now().Unix()) + brokerlocal.MaxSourceLifetime}
	if strings.HasPrefix(kind, "telegram.update.") { // the per-chat kind and the account-wide membership kind
		rec.Cadence = brokerlocal.Cadence{MinS: 1, MaxS: 25}
	}
	if capS > 0 {
		rec.CapS, rec.Cadence = uint32(capS), cad
	}
	h.propose(rec)
	return rec.ID
}

// restate makes or takes back the statement that no AI agent is behind a source, which goes on where it is.
func (h *harness) restate(src string, withoutAgent bool) {
	h.t.Helper()
	rec := h.proposed[src]
	rec.WithoutAgent = withoutAgent
	h.propose(rec)
}

func (h *harness) propose(rec brokerlocal.SourceRecord) {
	h.t.Helper()
	enc, err := brokerlocal.Marshal(rec)
	if err != nil {
		h.t.Fatal(err)
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	out := h.state.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: fmt.Sprintf("chg_%x", id),
		Kind: state.KindSource, ConnectionId: rec.Con, Object: enc})
	if s := out.GetStatus(); s != brokerlocal.OutcomeApplied && s != brokerlocal.OutcomeClipped {
		h.t.Fatalf("source: %s %s", s, out.GetCode())
	}
	if h.proposed == nil {
		h.proposed = map[string]brokerlocal.SourceRecord{}
	}
	h.proposed[rec.ID] = rec
}

// together runs add, which stores sources, while the host's reconcile is held, so each stream takes up all of its
// new sources at once: a test that counts gaps or batches then sees the same ones whichever comes first, the stream
// or the second source (one that joins a stream already up is told of it separately).
func (h *harness) together(add func()) {
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { h.host.SetReconcileGate(nil); close(release) }) }
	h.t.Cleanup(open)
	h.host.SetReconcileGate(func() { <-release })
	add()
	open()
}

// holdSource stops (on) or resumes acking a source's batches.
func (h *harness) holdSource(src string, on bool) {
	h.gw.mu.Lock()
	defer h.gw.mu.Unlock()
	if h.gw.holdSrc == nil {
		h.gw.holdSrc = map[string]bool{}
	}
	h.gw.holdSrc[src] = on
}

// removeSource proposes a source's removal over the state, as the tunnel's SOURCE proposal does.
func (h *harness) removeSource(con, src string) {
	h.t.Helper()
	enc, err := brokerlocal.Marshal(brokerlocal.SourceRecord{V: 1, ID: src, Con: con})
	if err != nil {
		h.t.Fatal(err)
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	out := h.state.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: fmt.Sprintf("chg_%x", id),
		Kind: state.KindSource, ConnectionId: con, Object: enc})
	if s := out.GetStatus(); s != brokerlocal.OutcomeApplied {
		h.t.Fatalf("removal: %s %s", s, out.GetCode())
	}
}

// waitFor polls cond (real time) until it holds or the deadline passes.
func (h *harness) waitFor(what string, d time.Duration, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// advance moves the fakes' clock by d in steps, applying due script changes, with a little real time after each
// step for the broker's goroutines.
func (h *harness) advance(script *fakes.Script, d, step time.Duration) {
	for moved := time.Duration(0); moved < d; moved += step {
		script.Advance(min(step, d-moved))
		time.Sleep(15 * time.Millisecond)
	}
}

// settle waits until the poll scheduler is idle (no poll in flight, nothing due on the clock as it stands) and every
// batch is acked, so the next clock step never lands inside a poll.
func (h *harness) settle() {
	h.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	acked := func() bool { // pendingAcks drains the gateway's queue: ack what it holds, as the ack loop does
		as := h.gw.pendingAcks()
		for _, a := range as {
			h.sch.Ack(a)
		}
		return len(as) == 0
	}
	for {
		if acked() && h.sch.Idle() {
			// Twice, with the scheduler's goroutines given a chance in between: an ack may have woken it.
			runtime.Gosched()
			time.Sleep(100 * time.Microsecond)
			if acked() && h.sch.Idle() {
				return
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatal("the scheduler doesn't settle")
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// advanceSettled moves the fakes' clock by d in steps of step, settling before each step and after the last: a
// poll's duration on the fake clock is then zero whatever the machine's load, so the scheduler's intervals and
// budget waits are the same on every run.
func (h *harness) advanceSettled(script *fakes.Script, d, step time.Duration) {
	h.t.Helper()
	for moved := time.Duration(0); moved < d; moved += step {
		h.settle()
		script.Advance(min(step, d-moved))
	}
	h.settle()
}

// eventually bounds the real time a test waits for something the broker must do but whose moment depends on how
// the machine schedules its goroutines (a reconnect, a status change): generous, since a loaded machine running
// many race-built packages at once may starve them for seconds; a test that passes waits only as long as it needs.
const eventually = time.Minute

// advanceUntil moves the fakes' clock a step at a time, the poll scheduler settled after each, until cond holds:
// for what the stream host does on its own clock, whose goroutines may run any time after their timer fired.
func (h *harness) advanceUntil(script *fakes.Script, step time.Duration, what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(eventually)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s (fake time %v)", what, script.Clock().Now())
		}
		h.advanceSettled(script, step, step)
		time.Sleep(2 * time.Millisecond)
	}
}

// advanceArmed waits (real time) until cond holds, moving the fakes' clock by d each time a timer due within d is
// pending, so a timer armed later than the code under test was expected to arm it still fires.
func (h *harness) advanceArmed(script *fakes.Script, d time.Duration, what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		if script.Clock().DueWithin(d) > 0 {
			script.Advance(d)
			continue
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// armed waits (real time) until a timer due exactly d from the fakes' clock's now is pending: the wait the code
// under test arms after it reports a state, so a test that sees the state moves the clock only once the wait counts
// from the time it expects.
func (h *harness) armed(script *fakes.Script, d time.Duration, what string) {
	h.t.Helper()
	c := script.Clock()
	h.waitFor(what, 5*time.Second, func() bool { return c.DueWithin(d) > c.DueWithin(d-time.Nanosecond) })
}

// batchesOf returns a source's batches.
func (h *harness) batchesOf(src string) []*brokerv1.WatchBatch {
	bs, _ := h.gw.received()
	var out []*brokerv1.WatchBatch
	for _, b := range bs {
		if b.GetSourceId() == src {
			out = append(out, b)
		}
	}
	return out
}

// pagesHave reports whether any page of a source's batches contains s.
func (h *harness) pagesHave(src, s string) bool {
	for _, b := range h.batchesOf(src) {
		for _, p := range b.GetPages() {
			if strings.Contains(string(p), s) {
				return true
			}
		}
	}
	return false
}

// status returns a source's state and reason as the scheduler sees them.
func (h *harness) status(src string) (string, string) {
	st, _ := h.sch.Status(src)
	return st.State, st.Reason
}

func verifyReceipt(t testing.TB, h *harness, b []byte) grant.Receipt {
	t.Helper()
	r, err := grant.VerifyReceipt(b, h.idPub)
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	return r
}

var _ verify.Outbound = (*streams.Guard)(nil) // the executor takes the guard as its outbound
