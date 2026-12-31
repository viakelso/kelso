package watch_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/netguard"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrA      = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrB      = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	host      = "api.sample.test"
	evilHost  = "evil.sample.test"
)

var epoch0 = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// --- the service ----------------------------------------------------------------------------------------------

type issue struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Updated string `json:"updated_at"`
}

type update struct {
	ID   int    `json:"update_id"`
	Text string `json:"text"`
}

type message struct {
	TS     string `json:"ts"`
	Text   string `json:"text"`
	Edited string `json:"edited_ts"`
}

type fault struct {
	status int
	header http.Header
}

type recorded struct {
	Host, Method, Path, Query, Auth string
	At                              time.Time
}

// service plays the sample connector's service over TLS on loopback: issues per project and messages per channel,
// timestamped by the fake clock, with faults, tokens it accepts and every request recorded.
type service struct {
	clk *clock.Fake

	mu       sync.Mutex
	issues   map[string][]issue
	messages map[string][]message
	listed   []json.RawMessage // items every issue listing starts with, whatever it asks for
	updates  []update          // pending bot updates; a poll with offset n confirms (deletes) those below n
	nextUpd  int
	tokens   map[string]bool // accepted bearer tokens
	faults   []fault
	reqs     []recorded
	perPage  int
	link     func(r *http.Request) string // overrides the Link header (property tests)
	header   http.Header                  // added to every answer
	searches bool                         // the search finds messages, newest first; otherwise nothing
	hold     chan struct{}                // when set, answers wait until it closes or the request ends
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, recorded{Host: hostOf(r.Host), Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Auth: r.Header.Get("Authorization"), At: s.clk.Now()})
	if hold := s.hold; hold != nil {
		s.mu.Unlock()
		select {
		case <-hold:
		case <-r.Context().Done():
			return
		}
		s.mu.Lock()
	}
	for k, vs := range s.header {
		w.Header()[k] = vs
	}
	if len(s.faults) > 0 {
		f := s.faults[0]
		s.faults = s.faults[1:]
		s.mu.Unlock()
		for k, vs := range f.header {
			w.Header()[k] = vs
		}
		w.WriteHeader(f.status)
		return
	}
	ok := s.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "api" && parts[1] == "projects" && parts[3] == "issues":
		s.listIssues(w, r, parts[2])
	case r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "api" && parts[1] == "channels" && parts[3] == "messages":
		s.listMessages(w, r, parts[2])
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "api" && parts[1] == "channels":
		// A fan-out's listing (TestFanOutRecencyChargedToItsGroup): the channels with messages.
		s.mu.Lock()
		var chans []map[string]string
		for _, c := range slices.Sorted(maps.Keys(s.messages)) {
			chans = append(chans, map[string]string{"id": c})
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var b []byte
		if r.URL.Query().Get("bare") != "" {
			b, _ = json.Marshal(chans) // the listing is the array (TestFanOutListingOverTheCap)
		} else {
			b, _ = json.Marshal(map[string]any{"channels": chans})
		}
		_, _ = w.Write(b)
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "api" && parts[1] == "search":
		s.mu.Lock()
		found := []map[string]string{}
		for c, ms := range s.messages {
			for _, m := range ms {
				if s.searches {
					found = append(found, map[string]string{"channel": c, "ts": m.TS})
				}
			}
		}
		s.mu.Unlock()
		slices.SortFunc(found, func(a, b map[string]string) int {
			return cmp.Or(strings.Compare(b["ts"], a["ts"]), strings.Compare(a["channel"], b["channel"]))
		})
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"matches": found[:min(len(found), 20)]})
		_, _ = w.Write(b)
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "v2" && parts[1] == "updates":
		s.listUpdates(w, r)
	default:
		http.NotFound(w, r)
	}
}

func hostOf(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

func (s *service) listIssues(w http.ResponseWriter, r *http.Request, project string) {
	q := r.URL.Query()
	s.mu.Lock()
	var out []issue
	for _, it := range s.issues[project] {
		if since := q.Get("updated_after"); since == "" || it.Updated >= since {
			out = append(out, it)
		}
	}
	per := s.perPage
	link := s.link
	listed := slices.Clone(s.listed)
	s.mu.Unlock()
	slices.SortStableFunc(out, func(a, b issue) int { return strings.Compare(a.Updated, b.Updated) })
	if n, err := strconv.Atoi(q.Get("per_page")); err == nil && (per == 0 || n < per) {
		per = n
	}
	if per <= 0 {
		per = 50
	}
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(page, 1)
	lo := min((page-1)*per, len(out))
	hi := min(lo+per, len(out))
	if link != nil {
		if l := link(r); l != "" {
			w.Header().Set("Link", l)
		}
	} else if hi < len(out) {
		q.Set("page", strconv.Itoa(page+1))
		w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?%s>; rel="next"`, host, r.URL.Path, q.Encode()))
	}
	w.Header().Set("Content-Type", "application/json")
	items := []any{}
	for _, x := range listed {
		items = append(items, x)
	}
	for _, x := range out[lo:hi] {
		items = append(items, x)
	}
	b, _ := json.Marshal(items)
	_, _ = w.Write(b)
}

func (s *service) listMessages(w http.ResponseWriter, r *http.Request, channel string) {
	since := r.URL.Query().Get("since")
	s.mu.Lock()
	var out []message
	for _, m := range s.messages[channel] {
		if since == "" || m.TS >= since {
			out = append(out, m)
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]any{"messages": append([]message{}, out...), "next_cursor": ""})
	_, _ = w.Write(b)
}

// listUpdates answers as bot update services do: an offset confirms every update below it, which the service then
// deletes for good; the rest are returned.
func (s *service) listUpdates(w http.ResponseWriter, r *http.Request) {
	off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	s.mu.Lock()
	s.updates = slices.DeleteFunc(s.updates, func(u update) bool { return u.ID < off })
	out := append([]update{}, s.updates...)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]any{"ok": true, "result": out})
	_, _ = w.Write(b)
}

// pushUpdate queues a bot update and returns its id.
func (s *service) pushUpdate(text string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextUpd++
	s.updates = append(s.updates, update{ID: s.nextUpd, Text: text})
	return s.nextUpd
}

func (s *service) pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.updates)
}

// putIssue creates or updates an issue now.
func (s *service) putIssue(project string, id int, title string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now().UTC().Format(time.RFC3339)
	list := s.issues[project]
	for i := range list {
		if list[i].ID == id {
			list[i].Title, list[i].Updated = title, now
			return
		}
	}
	s.issues[project] = append(list, issue{ID: id, Title: title, Updated: now})
}

// postMessage posts a message now (ts in unix seconds with a sequence fraction, as chat services write them).
func (s *service) postMessage(channel, text string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := fmt.Sprintf("%d.%06d", s.clk.Now().Unix(), len(s.messages[channel])+1)
	s.messages[channel] = append(s.messages[channel], message{TS: ts, Text: text, Edited: ts})
	return ts
}

func (s *service) fail(f ...fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, f...)
}

func (s *service) requests() []recorded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

// --- the gateway's side ---------------------------------------------------------------------------------------

// gateway is the session's Sender: it records frames and, when autoAck is on, acks each batch when the test
// settles.
type gateway struct {
	mu        sync.Mutex
	fail      bool
	autoAck   bool
	batches   []*brokerv1.WatchBatch
	summaries []*brokerv1.PollSummary
	statuses  []*brokerv1.SourceStatus
	shares    []*brokerv1.BudgetShare
	acked     int                        // batches acked so far (by index)
	onBatch   func(*brokerv1.WatchBatch) // called with each batch before its send returns
}

func (g *gateway) SendWatchBatch(b *brokerv1.WatchBatch) error {
	g.mu.Lock()
	if g.fail {
		g.mu.Unlock()
		return watch.ErrNoSession
	}
	g.batches = append(g.batches, b)
	fn := g.onBatch
	g.mu.Unlock()
	if fn != nil {
		fn(b)
	}
	return nil
}

func (g *gateway) SendPollSummary(p *brokerv1.PollSummary) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail {
		return watch.ErrNoSession
	}
	g.summaries = append(g.summaries, p)
	return nil
}

func (g *gateway) SendBudgetShare(b *brokerv1.BudgetShare) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail {
		return watch.ErrNoSession
	}
	g.shares = append(g.shares, b)
	return nil
}

// budgetShares returns the BudgetShare frames received so far.
func (g *gateway) budgetShares() []*brokerv1.BudgetShare {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.shares)
}

func (g *gateway) SendSourceStatus(st *brokerv1.SourceStatus) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail {
		return watch.ErrNoSession
	}
	g.statuses = append(g.statuses, st)
	return nil
}

// pendingAcks returns the acks for the batches received since the last call.
func (g *gateway) pendingAcks() []*brokerv1.WatchAck {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.autoAck {
		return nil
	}
	var out []*brokerv1.WatchAck
	for _, b := range g.batches[g.acked:] {
		out = append(out, &brokerv1.WatchAck{SourceId: b.GetSourceId(), Seq: b.GetSeq(), Epoch: b.GetEpoch()})
	}
	g.acked = len(g.batches)
	return out
}

func (g *gateway) received() (b []*brokerv1.WatchBatch, s []*brokerv1.PollSummary, st []*brokerv1.SourceStatus) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.batches), slices.Clone(g.summaries), slices.Clone(g.statuses)
}

// --- the broker -----------------------------------------------------------------------------------------------

type prober struct{}

func (prober) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{ID: "acct-1"}, nil
}

// harness is a broker without a tunnel: the real store, state, outbound, leak scan and receipt log, with the
// sample service on loopback, a fake clock, and a scheduler driven by the test.
type harness struct {
	keys     watch.RateKeys
	t        testing.TB
	ctx      context.Context
	cancel   context.CancelFunc
	clk      *clock.Fake
	dir      string
	kr       *localfile.Keyring
	svc      *service
	gw       *gateway
	st       *store.Store
	state    *state.State
	srcs     *watch.Sources
	sch      *watch.PollScheduler
	rl       *receipts.Log
	receipts failingReceipts // rl, as the scheduler gets it
	idPub    ed25519.PublicKey
	signer   cose.Ed25519Signer
	out      *outbound.Outbound
	outCfg   outbound.Config
	ms       *state.Manifests
	runDone  chan struct{}
	conA     string // sample, token A
	conB     string // sample, token B, root principals usrB only
	tokA     string
	tokB     string
	tokS     string // the stream slot's canary on conA
	rnd      func() float64
	lim      *ceiling.Limiter // the ceiling's limiter, shared with calls, when set
	slots    uint             // the connections' requests at once, when set
	groups   *ceiling.Groups  // the rate group budget, shared with calls, when set
	log      *slog.Logger     // the scheduler's log, when set
	mail     verify.Mail      // the mail transport, when set
	maxPolls int              // polls in flight across connections, when set
}

type hopt func(*harness)

// withLimiter shares a ceiling limiter on the fake clock between the scheduler's polls and the test's calls.
func withLimiter(h *harness) { h.lim = ceiling.NewLimiter(h.clk.Now, 32) }

// withGroups shares a rate group budget between the scheduler's polls and the test's calls.
func withGroups(h *harness) { h.groups = ceiling.NewGroups() }

// manifestJSON returns the sample manifest, edited by change.
func manifestJSON(t testing.TB, change func(m map[string]any)) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if change == nil {
		return b
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newHarness(t testing.TB, opts ...hopt) *harness {
	t.Helper()
	h := &harness{t: t, clk: clock.NewFake(epoch0), dir: t.TempDir(), gw: &gateway{autoAck: true},
		rnd: func() float64 { return 0.5 }}
	h.svc = &service{clk: h.clk, issues: map[string][]issue{}, messages: map[string][]message{}, tokens: map[string]bool{}}
	h.tokA, h.tokB, h.tokS = canary.GitHubPAT("watch-a"), canary.GitHubPAT("watch-b"), canary.GitHubPAT("watch-stream")
	h.svc.tokens[h.tokA], h.svc.tokens[h.tokB] = true, true
	for _, o := range opts {
		o(h)
	}
	if h.ms == nil {
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(t, nil)}}); err != nil {
			t.Fatal(err)
		}
	}
	h.listen()
	kp := filepath.Join(h.dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	var err error
	if h.kr, err = localfile.New(kp); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h.idPub, h.signer = pub, cose.Ed25519Signer{Kid: grant.BrokerID(pub), Priv: priv}
	h.open()
	wide := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"sample.*"}, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4}}
	if h.slots > 0 {
		wide.Rate.Concurrency = h.slots
	}
	recA, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "sample", Major: 1, Ceiling: &wide})
	if err != nil {
		t.Fatal(err)
	}
	h.conA = recA.ID
	onlyB := wide
	onlyB.RootPrincipals = []string{usrB}
	recB, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "sample", Major: 1, Ceiling: &onlyB,
		AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	h.conB = recB.ID
	for _, c := range []struct{ con, slot, tok string }{{h.conA, "default", h.tokA}, {h.conA, "stream", h.tokS},
		{h.conB, "default", h.tokB}, {h.conB, "stream", canary.GitHubPAT("watch-stream-b")}} {
		if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: c.con, Slot: c.slot, Kind: store.KindToken,
			Secret: []byte(c.tok)}); err != nil {
			t.Fatal(err)
		}
	}
	h.start()
	return h
}

// listen serves the service on loopback TLS for host and evilHost.
func (h *harness) listen() {
	ca := fakes.Start(h.t).CA
	cert, err := ca.Issue(host, evilHost)
	if err != nil {
		h.t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	srv := &http.Server{Handler: h.svc, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	h.t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().String()
	resolve := netguard.StaticResolver{host: {netip.MustParseAddr("127.0.0.1")}, evilHost: {netip.MustParseAddr("127.0.0.1")}}
	d := &netguard.Dialer{Resolver: resolve, AllowPrivate: []string{host, evilHost},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		}}
	h.outCfg = outbound.Config{Dialer: d, RootCAs: ca.Pool, UserAgent: "kelso-broker/test", Now: h.clk.Now}
}

// open opens the store, the state and the receipt log (again, after a restart).
func (h *harness) open() {
	h.t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(h.dir, "state.db"), KeyWrapper: h.kr, Workspace: workspace,
		BrokerGroup: group, Now: h.clk.Now})
	if err != nil {
		h.t.Fatal(err)
	}
	h.st = st
	if h.out, err = outbound.New(h.outCfg, st); err != nil {
		h.t.Fatal(err)
	}
	h.srcs = watch.NewSources(h.ms, h.clk)
	if h.state, err = state.New(ctx, state.Config{Store: st, Manifests: h.ms, Workspace: workspace, BrokerID: h.signer.Kid,
		Prober: prober{}, Signer: h.signer, Now: h.clk.Now, Sources: h.srcs}); err != nil {
		h.t.Fatal(err)
	}
	h.out.SetPermits(h.state)
	if h.rl, err = receipts.New(st, h.signer, receipts.Options{Now: h.clk.Now}); err != nil {
		h.t.Fatal(err)
	}
	h.receipts.set(h.rl, 0)
	h.ctx = ctx
}

// failingReceipts is the receipt log with a number of writes that fail first.
type failingReceipts struct {
	mu   sync.Mutex
	log  watch.ReceiptLog
	fail int
}

func (f *failingReceipts) set(l watch.ReceiptLog, fail int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log, f.fail = l, fail
}

func (f *failingReceipts) left() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fail
}

func (f *failingReceipts) Append(ctx context.Context, r grant.Receipt) ([]byte, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return nil, 0, errors.New("the receipt log refuses")
	}
	return f.log.Append(ctx, r)
}

func (f *failingReceipts) Healthy() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.log.Healthy()
}

// failReceipts makes the next n receipts fail; the function it returns gives how many are left.
func (h *harness) failReceipts(n int) (left func() int) {
	h.receipts.set(h.rl, n)
	return h.receipts.left
}

// start creates the scheduler (taking a new epoch), connects it and runs it.
func (h *harness) start() {
	h.t.Helper()
	cfg := watch.Config{State: h.state, Sources: h.srcs, Outbound: h.out, Scanner: leakscan.Scanner{}, Receipts: &h.receipts,
		Clock: h.clk, Rand: h.rnd, MaxConcurrent: h.maxPolls, Keys: h.keys}
	if h.lim != nil {
		cfg.Limiter = h.lim
	}
	if h.groups != nil {
		cfg.Groups = h.groups
	}
	if h.log != nil {
		cfg.Log = h.log
	}
	if h.mail != nil {
		cfg.Mail = h.mail
	}
	sch, err := watch.NewScheduler(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.sch = sch
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.runDone = make(chan struct{})
	go func() {
		defer close(h.runDone)
		_ = sch.Run(ctx)
	}()
	sch.Connected(h.gw)
	h.t.Cleanup(h.stop)
	h.settle()
}

// stop ends the scheduler and closes the store (a crash, as far as the store is concerned: nothing is flushed).
func (h *harness) stop() {
	if h.cancel == nil {
		return
	}
	h.cancel()
	<-h.runDone
	h.cancel = nil
	h.out.CloseIdle()
	_ = h.st.Close()
}

// restartSession ends the tunnel session and opens a new one, the scheduler running on.
func (h *harness) restartSession() {
	h.sch.Disconnected()
	h.sch.Connected(h.gw)
}

// restart stops the broker and starts it again over the same state directory.
func (h *harness) restart() {
	h.t.Helper()
	h.stop()
	h.open()
	h.start()
}

// settle waits until the scheduler is idle, acking batches as the gateway would when autoAck is on.
func (h *harness) settle() {
	h.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		for _, a := range h.gw.pendingAcks() {
			h.sch.Ack(a)
		}
		if h.sch.Idle() {
			// Twice, with the scheduler's goroutines given a chance in between: an ack may have woken it. A batch
			// that arrived meanwhile is acked, never dropped: pendingAcks hands out each batch's ack once, and an ack
			// taken here but not given to the scheduler left the batch unacked, so a reconnect sent it again.
			runtime.Gosched()
			late := h.gw.pendingAcks()
			if h.sch.Idle() && len(late) == 0 {
				return
			}
			for _, a := range late {
				h.sch.Ack(a)
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatal("scheduler doesn't settle")
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// advance moves the fake clock by d in steps of step, settling after each.
func (h *harness) advance(d, step time.Duration) {
	h.t.Helper()
	for moved := time.Duration(0); moved < d; moved += step {
		h.clk.Advance(min(step, d-moved))
		h.settle()
	}
}

// source proposes a source over the state, as the tunnel's SOURCE proposal does.
func (h *harness) source(rec brokerlocal.SourceRecord) *brokerv1.ChangeOutcome {
	h.t.Helper()
	out := h.apply(rec)
	h.settle()
	return out
}

// apply proposes a source as source does, without waiting for the scheduler to settle.
func (h *harness) apply(rec brokerlocal.SourceRecord) *brokerv1.ChangeOutcome {
	h.t.Helper()
	b, err := brokerlocal.Marshal(rec)
	if err != nil {
		h.t.Fatal(err)
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: fmt.Sprintf("chg_%x", id), Kind: state.KindSource,
		ConnectionId: rec.Con, Object: b})
}

var srcSeq int

func srcID() string {
	srcSeq++
	return fmt.Sprintf("src_%026d", srcSeq)
}

func args(t testing.TB, m map[string]any) []byte {
	t.Helper()
	b, err := brokerlocal.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// issueSource is a source of sample.issue.changed on project p with a cap.
func (h *harness) issueSource(con, root, project string, capS uint32) brokerlocal.SourceRecord {
	return brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: con, Kind: "sample.issue.changed",
		Args: args(h.t, map[string]any{"project": project}), Cadence: brokerlocal.Cadence{MinS: 30, MaxS: min(capS, 300)},
		CapS: capS, Root: root, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
}

func (h *harness) messageSource(con, channel string) brokerlocal.SourceRecord {
	return brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: con, Kind: "sample.message.created",
		Args: args(h.t, map[string]any{"channel": channel}), Cadence: brokerlocal.Cadence{MinS: 10, MaxS: 30},
		CapS: 30, Root: usrA, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
}

func (h *harness) updateSource(con string) brokerlocal.SourceRecord {
	return brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: con, Kind: "sample.update.received",
		Args: args(h.t, map[string]any{}), Cadence: brokerlocal.Cadence{MinS: 10, MaxS: 30},
		CapS: 30, Root: usrA, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
}

func expectApplied(t testing.TB, o *brokerv1.ChangeOutcome) {
	t.Helper()
	if o.GetStatus() != brokerlocal.OutcomeApplied && o.GetStatus() != brokerlocal.OutcomeClipped {
		t.Fatalf("outcome %s %s", o.GetStatus(), o.GetCode())
	}
}

// itemIDs returns the item ids in a source's batches, in order.
func itemIDs(t testing.TB, batches []*brokerv1.WatchBatch, src string, list, id string) []string {
	t.Helper()
	var out []string
	for _, b := range batches {
		if b.GetSourceId() != src {
			continue
		}
		for _, p := range b.GetPages() {
			var doc any
			if err := json.Unmarshal(p, &doc); err != nil {
				t.Fatalf("page: %v", err)
			}
			items := doc
			if list != "" {
				items = doc.(map[string]any)[strings.TrimPrefix(list, "/")]
			}
			for _, it := range items.([]any) {
				out = append(out, fmt.Sprint(it.(map[string]any)[strings.TrimPrefix(id, "/")]))
			}
		}
	}
	return out
}

func verifyReceipt(t testing.TB, h *harness, b []byte) grant.Receipt {
	t.Helper()
	r, err := grant.VerifyReceipt(b, h.idPub)
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	return r
}
