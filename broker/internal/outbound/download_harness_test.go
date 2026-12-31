package outbound_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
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
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Test services for file steps. Each models one mechanism of 25 Per connector; the hosts are served by one scripted
// TLS server (svcAddr), the fakes' storage hosts by the fakes (fakes.HostFiles, fakes.HostFilesStorage).
const (
	hostAPI     = "api.filesvc.test"   // fence of the filesvc connector
	hostMedia   = "media.filesvc.test" // inject file host (same registrable domain)
	hostMedia2  = "media2.filesvc.test"
	hostStore   = "blob.storage.test"  // cred: none file host
	hostExtra   = "objects.local.test" // a record file_hosts entry (cred: none, redirect target only)
	hostEvil    = "evil.attacker.test" // never declared
	hostSlack   = "slack.com"
	hostSlackF  = "files.slack.com"
	hostLinear  = "api.linear.app"
	hostLinearU = "uploads.linear.app"
	hostNotion  = "api.notion.com"
	hostNotionS = "prod-files-secure.s3.us-west-2.amazonaws.com"
	hostTG      = "api.telegram.org"
)

var svcHosts = []string{hostAPI, hostMedia, hostMedia2, hostStore, hostExtra, hostEvil, hostSlack, hostSlackF, hostLinear,
	hostLinearU, hostNotion, hostNotionS, hostTG}

// filesManifests are test manifests modelled on 25's table.
var filesManifests = map[string]string{
	"filesvc": `{"id":"filesvc","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"pat","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/user"},"steady":"always"},
 "fence":{"default":["https://api.filesvc.test/"]},
 "raw":{"base":"https://api.filesvc.test","prefixes":["/files/","/items/"]},
 "files":{"hosts":[
   {"id":"media","host":"media.filesvc.test","cred":"inject","note":"the service's own media host"},
   {"id":"store","host":"blob.storage.test","cred":"none"}],
  "max_hops":3,"max_bytes":1048576},
 "ops":[
  {"id":"filesvc.meta.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/meta/{id}"}]},
  {"id":"filesvc.item.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/items/{id}"}]},
  {"id":"filesvc.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/files/{id}/content","file":true}],"bind":["id"],
   "file":{"binding":"route","size":"/size"}},
  {"id":"filesvc.blob.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/blob/{name+}","host":"media","file":true}],
   "bind":["name"],"file":{"binding":"metadata"}},
  {"id":"filesvc.signed.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/s/{key}","host":"store","file":true,"query":"signed"}],
   "bind":["key"],"file":{"binding":"metadata"}},
  {"id":"filesvc.mail.download","version":1,"kind":"read","risk":1,"effects":[],
   "transfer":{"download":"json_base64","pointer":"/data"},
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/files/{id}/json","file":true}],"bind":["id"],
   "file":{"binding":"route"}}]}`,
	"slack": `{"id":"slack","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"bot","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/api/auth.test"},"steady":"always"},
 "fence":{"default":["https://slack.com/api/"]},
 "files":{"hosts":[{"id":"slack-files","host":"files.slack.com","cred":"inject","note":"Slack's own file host"}],"max_hops":1},
 "ops":[
  {"id":"slack.file.info","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/api/files.info"}]},
  {"id":"slack.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download","reads":["slack.file.info"],
   "routes":[{"method":"GET","path":"/files-pri/{file_ref}/download/{name+}","host":"slack-files","file":true}],
   "bind":["file_ref","name"],"file":{"binding":"metadata"}}]}`,
	"linear": `{"id":"linear","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"key","kind":"header","header":{"name":"Authorization","scheme":""}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/me"},"steady":"always"},
 "fence":{"default":["https://api.linear.app/"]},
 "files":{"hosts":[{"id":"linear-uploads","host":"uploads.linear.app","cred":"inject","note":"Linear's upload host"}],"max_hops":0},
 "ops":[
  {"id":"linear.issue.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/issue/{id}"}]},
  {"id":"linear.upload.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download","reads":["linear.issue.get"],
   "routes":[{"method":"GET","path":"/{org}/{file}/{name+}","host":"linear-uploads","file":true}],
   "bind":["org","file","name"],"file":{"binding":"metadata"}}]}`,
	"notion": `{"id":"notion","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"int","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/v1/users/me"},"steady":"always"},
 "fence":{"default":["https://api.notion.com/v1/"]},
 "files":{"hosts":[{"id":"notion-files","host":"prod-files-secure.s3.us-west-2.amazonaws.com","cred":"none"}],"max_hops":1},
 "ops":[
  {"id":"notion.block.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/v1/blocks/{id}"}]},
  {"id":"notion.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download","reads":["notion.block.get"],
   "routes":[{"method":"GET","path":"/{space}/{file}/{name+}","host":"notion-files","file":true,"query":"signed"}],
   "bind":["space","file","name"],"file":{"binding":"metadata"}}]}`,
	// selfhost: a self-hosted server whose fence and inject file host both come from config (25 Self-hosted).
	"selfhost": `{"id":"selfhost","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"pat","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/user"},"steady":"always"},
 "config":[
  {"name":"host","description":"The server's host name.","pattern":"^[a-z0-9.-]+$"},
  {"name":"files","description":"The server's file host name.","pattern":"^[a-z0-9.-]+$"}],
 "fence":{"default":["https://{config.host}/"]},
 "files":{"hosts":[{"id":"media","host":"{config.files}","cred":"inject","note":"the server's own file host"}]},
 "ops":[
  {"id":"selfhost.meta.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/meta/{id}"}]},
  {"id":"selfhost.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["selfhost.meta.get"],"routes":[{"method":"GET","path":"/f/{name+}","host":"media","file":true}],
   "bind":["name"],"file":{"binding":"metadata"}}]}`,
	"telegram": `{"id":"telegram","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"bot","kind":"path","path":{"prefix":"bot"}}]},
 "account":{"id":"/result/id","probe":{"method":"GET","path":"/getMe"},"steady":"always"},
 "fence":{"default":["https://api.telegram.org/"]},
 "files":{"path":{"prefix":"file/bot"},"max_hops":0,"max_bytes":20971520},
 "ops":[
  {"id":"telegram.file.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/getFile"}]},
  {"id":"telegram.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download","reads":["telegram.file.get"],
   "routes":[{"method":"GET","path":"/{file_path+}","file":true}],"bind":["file_path"],"file":{"binding":"connection"}}]}`,
}

// hit is one request the scripted server received.
type hit struct {
	Host, Path, Query string
	Header            http.Header
}

// svc is the scripted server: handlers by host and path prefix, and every request recorded.
type svc struct {
	mu       sync.Mutex
	hits     []hit
	handlers map[string]http.HandlerFunc // "host" + path prefix
}

func (s *svc) handle(hostPath string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[hostPath] = h
}

func (s *svc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.mu.Lock()
	s.hits = append(s.hits, hit{Host: host, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Header: r.Header.Clone()})
	var best string
	var h http.HandlerFunc
	for k, v := range s.handlers {
		if strings.HasPrefix(host+r.URL.EscapedPath(), k) && len(k) > len(best) {
			best, h = k, v
		}
	}
	s.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r)
}

func (s *svc) all() []hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hit(nil), s.hits...)
}

func (s *svc) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits = nil
}

// fworld is a broker without a tunnel for file steps: real store, state, outbound, leak scan and executor.
type fworld struct {
	out      *outbound.Outbound
	t        *testing.T
	ctx      context.Context
	env      *fakes.Env
	svc      *svc
	state    *state.State
	exec     *verify.Executor
	limiter  *ceiling.Limiter
	gk       cose.Ed25519Signer
	brokerID string
	brokerPK ed25519.PublicKey
	resolver *rebindResolver
	receipts *receipts.Log
}

// rebindResolver answers fixed addresses, and a later answer for a host from its nth lookup on.
type rebindResolver struct {
	mu      sync.Mutex
	base    netguard.StaticResolver
	rebind  map[string]netip.Addr
	from    map[string]int
	lookups map[string]int
}

func (r *rebindResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	host = strings.ToLower(host)
	r.lookups[host]++
	n := r.lookups[host]
	a, ok := r.rebind[host]
	from := r.from[host]
	r.mu.Unlock()
	if ok && n >= from {
		return []netip.Addr{a}, nil
	}
	return r.base.LookupNetIP(ctx, network, host)
}

func (r *rebindResolver) rebindAt(host string, n int, a netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rebind[host], r.from[host] = a, n
}

// stubProber accepts every credential for account 1001.
type stubProber struct{}

func (stubProber) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{ID: "1001"}, nil
}

func newFWorld(t *testing.T) *fworld {
	t.Helper()
	return newFWorldClock(t, nil)
}

// newFWorldClock is newFWorld with the outbound's clock now (nil: the real one).
func newFWorldClock(t *testing.T, now func() time.Time) *fworld {
	t.Helper()
	ctx := context.Background()
	env := fakes.Start(t)
	s := &svc{handlers: map[string]http.HandlerFunc{}}
	cert, err := env.CA.Issue(svcHosts...)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	// The fakes' hosts resolve to 127.0.0.1 and the scripted hosts to 127.0.0.2; the dialer connects by address.
	res := &rebindResolver{base: netguard.StaticResolver{}, rebind: map[string]netip.Addr{}, from: map[string]int{},
		lookups: map[string]int{}}
	var allow []string
	for _, h := range fakes.Hosts {
		res.base[h] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		allow = append(allow, h)
	}
	for _, h := range svcHosts { // the scripted hosts win over a fake of the same name
		res.base[h] = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
		allow = append(allow, h)
	}
	svcAddr := ln.Addr().String()
	d := &netguard.Dialer{Resolver: res, AllowPrivate: allow,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var nd net.Dialer
			if strings.HasPrefix(addr, "127.0.0.2:") {
				return nd.DialContext(ctx, network, svcAddr)
			}
			if strings.HasPrefix(addr, "127.0.0.1:") {
				return nd.DialContext(ctx, network, env.Addr)
			}
			t.Errorf("dial to a non-test address %s", addr)
			return nil, net.ErrClosed
		}}
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	out, err := outbound.New(outbound.Config{Dialer: d, RootCAs: env.CA.Pool, UserAgent: "kelso-broker/test", Now: now}, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.CloseIdle)
	var src []state.ManifestSource
	for id, js := range filesManifests {
		m, err := manifest.Decode([]byte(js))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		for _, f := range manifest.Lint(m) {
			if strings.HasPrefix(f.Code, "files_") {
				t.Fatalf("%s: lint %s", id, f.Code)
			}
		}
		src = append(src, state.ManifestSource{JSON: []byte(js)})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	idPub, idPriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := grant.BrokerID(idPub)
	idSigner := cose.Ed25519Signer{Kid: brk, Priv: idPriv}
	sta, err := state.New(ctx, state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: brk, Prober: stubProber{},
		Signer: idSigner})
	if err != nil {
		t.Fatal(err)
	}
	out.SetPermits(sta)
	sta.SetGatewayFileProtocol(grant.FileProtocol) // a gateway that speaks the file protocol (Welcome.file_protocol)
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	gk := cose.Ed25519Signer{Kid: "gk_1", Priv: gpriv}
	ks := grant.Keyset{V: 1, Wsp: workspace, Seq: 1, Iat: uint64(time.Now().Add(-time.Hour).Unix()),
		Keys: []grant.KeysetKey{{Kid: gk.Kid, Alg: grant.AlgEd25519, Pub: gpub}}}
	rl, err := receipts.New(st, idSigner, receipts.Options{})
	if err != nil {
		t.Fatal(err)
	}
	lim := ceiling.NewLimiter(time.Now, 32)
	ex, err := verify.New(verify.Config{BrokerID: brk, Workspace: workspace, Boot: time.Now().Add(-time.Minute),
		Keys: verify.StaticKeys(ks), State: sta, Limiter: lim, Outbound: out, Scanner: leakscan.Scanner{},
		Credentials: sta, Receipts: rl})
	if err != nil {
		t.Fatal(err)
	}
	return &fworld{t: t, ctx: ctx, env: env, svc: s, out: out, state: sta, exec: ex, limiter: lim, gk: gk, brokerID: brk,
		brokerPK: idPub, resolver: res, receipts: rl}
}

func u64(n uint64) *uint64 { return &n }

// filesCeiling is a ceiling with files: read.
func filesCeiling(conc uint, extra ...brokerlocal.FenceEntry) brokerlocal.Ceiling {
	c := wide
	c.Files = brokerlocal.TierRead
	c.Rate.Concurrency = conc
	if len(extra) > 0 {
		c.FileHosts = extra
	}
	return c
}

// fconn adds a connection with a ceiling and a token credential.
func (w *fworld) fconn(connector string, c brokerlocal.Ceiling, secret string) string {
	w.t.Helper()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: connector, Major: 1, Ceiling: &c,
		AllowSharedAccount: true}) // the stub prober gives every credential one account
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: rec.ID, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
		w.t.Fatal(err)
	}
	return rec.ID
}

// step describes one file step grant and request.
type step struct {
	con, op, url string
	xfer         string
	maxb, redir  *uint64
	root         string
	header       http.Header
	tmo          *uint64
	plain        bool // an ordinary read, without xfer or limits
}

func (w *fworld) grant(s step) []byte {
	w.t.Helper()
	h := s.header
	if h == nil {
		h = http.Header{}
	}
	rh, err := grant.RequestHash(http.MethodGet, s.url, h, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	root := s.root
	if root == "" {
		root = usrA
	}
	ch, _ := grant.ChainHash(root, agent)
	now := uint64(time.Now().Unix())
	g := grant.Grant{V: 1, Kid: w.gk.Kid, Iss: "https://kelso.example.org", Aud: w.brokerID, Wsp: workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_1", Con: s.con,
		Act:   grant.Action{K: grant.ActionHTTP, Op: s.op, Slot: brokerlocal.SlotDefault, RH: rh, Xfer: s.xfer, Consumer: "app_01"},
		Cls:   grant.Class{Kind: "read", Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: root, Leaf: agent, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	if s.maxb != nil || s.redir != nil || s.tmo != nil {
		g.Lim = &grant.Limits{MaxB: s.maxb, Redir: s.redir, Tmo: s.tmo}
	}
	b, err := grant.Sign(w.ctx, w.gk, g)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

// exec runs the step and returns the result (the stream not yet read).
func (w *fworld) start(s step) verify.Result {
	w.t.Helper()
	return w.startCtx(w.ctx, s)
}

// startCtx is start under a context of its own.
func (w *fworld) startCtx(ctx context.Context, s step) verify.Result {
	w.t.Helper()
	if s.xfer == "" && !s.plain {
		s.xfer = grant.XferBody
	}
	if s.maxb == nil && !s.plain {
		s.maxb = u64(1 << 20)
	}
	hr := &brokerv1.HttpRequest{Method: http.MethodGet, Url: s.url}
	for k, vs := range s.header {
		for _, v := range vs {
			hr.Headers = append(hr.Headers, &brokerv1.Header{Name: k, Value: v})
		}
	}
	return w.exec.Exec(ctx, &brokerv1.ExecRequest{ExecId: "x1", Grant: w.grant(s), Action: &brokerv1.ExecRequest_Http{Http: hr}}, nil)
}

// outcome is a finished step: the first frame, the body and the trailer (nil without a stream).
type outcome struct {
	frame   *brokerv1.ExecResult
	body    []byte
	trailer *brokerv1.ExecTrailer
}

func (o outcome) status() (brokerv1.ExecResult_Status, string) {
	if o.trailer != nil {
		return o.trailer.GetStatus(), o.trailer.GetRefusal()
	}
	return o.frame.GetStatus(), o.frame.GetRefusal()
}

func (o outcome) receipt() []byte {
	if o.trailer != nil {
		return o.trailer.GetReceipt()
	}
	return o.frame.GetReceipt()
}

func (w *fworld) run(s step) outcome {
	w.t.Helper()
	r := w.start(s)
	o := outcome{frame: r.Frame}
	if r.Stream != nil {
		if !r.Frame.GetStream() {
			w.t.Fatal("a stream without the stream flag")
		}
		o.body, o.trailer = verify.Drain(w.ctx, r.Stream)
	}
	return o
}

func (w *fworld) expect(o outcome, st brokerv1.ExecResult_Status, code string) {
	w.t.Helper()
	if gs, gc := o.status(); gs != st || gc != code {
		w.t.Fatalf("outcome %s/%q, want %s/%q", gs, gc, st, code)
	}
}

// receiptOf verifies the outcome's receipt v3.
func (w *fworld) receiptOf(o outcome) grant.Receipt {
	w.t.Helper()
	r, err := grant.VerifyReceipt(o.receipt(), w.brokerPK)
	if err != nil {
		w.t.Fatalf("receipt: %v", err)
	}
	if r.V != grant.ReceiptV3 || len(r.Hosts) == 0 {
		w.t.Fatalf("not a v3 receipt with hosts: v%d %v", r.V, r.Hosts)
	}
	return r
}

// serve answers a file.
func serve(data []byte, typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", typ)
		_, _ = w.Write(data)
	}
}

// redirectTo answers a 302 to loc.
func redirectTo(loc string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	}
}

// carries reports whether a request carried secret anywhere in its headers, path or query, in any form.
func carries(h hit, secret []byte) bool {
	var b bytes.Buffer
	b.WriteString(h.Path + "?" + h.Query + "\n")
	_ = h.Header.Write(&b)
	return leakscan.Contains([][]byte{secret}, b.Bytes()) > 0
}

func newSecret(label string) string { return canary.New(label) }

var _ = json.Marshal
