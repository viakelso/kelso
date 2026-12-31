package streams

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// Socket mode's fixed pointers (the mechanism is Slack's): the hello names the app, every envelope names the app it
// is for and the workspace it came from.
const (
	ptrType      = "/type"
	ptrHelloApp  = "/connection_info/app_id"
	ptrEnvApp    = "/payload/api_app_id"
	typeHello    = "hello"
	typeDisconn  = "disconnect"
	helloTimeout = 30 * time.Second
)

// retry is how a session ended: after wait (0: the next backoff step), and whether the session had been up. A
// socket-mode session whose hello named an app another connection's socket already streams with ends attached:
// gone is that socket's, and the runner's sources are served by it until it closes.
type retry struct {
	told bool // the host tells the sources why (runner.notPermitted)
	wait time.Duration
	up   bool
	att  *attachment
}

// attachment is a runner's place on another connection's socket of the same service app.
type attachment struct {
	connector, app string
	gone           <-chan struct{}
	acct           string
	t0             time.Time
}

// runSocket keeps a websocket or socket-mode stream open, reconnecting with backoff until ctx ends.
func (r *runner) runSocket(ctx context.Context) {
	n := 0
	for ctx.Err() == nil {
		st, ok := r.resolve()
		if !ok {
			return
		}
		start := r.h.c.Clock.Now()
		rt := r.session(ctx, st)
		if rt.att != nil {
			r.attached(ctx, rt.att)
			// The holder's session ended: connect again in one to two seconds (jittered, so the app's connections
			// don't all call at once; another attached runner may hold the socket by then).
			n, rt = 0, retry{wait: r.backoff(1)}
		}
		r.down(false)
		if ctx.Err() != nil {
			return
		}
		if rt.up && r.h.c.Clock.Now().Sub(start) >= StableAfter {
			n = 0
		}
		wait := rt.wait
		if wait == 0 {
			wait = r.backoff(n)
			n++
			if !rt.up && !rt.told {
				r.setStatus(watch.StateDegraded, ReasonBackoff, 0)
			}
		}
		if !r.wait(ctx, wait, false) {
			return
		}
	}
}

// session opens the stream once and reads it until it fails or ctx ends.
func (r *runner) session(ctx context.Context, st stream) retry {
	conn, m, err := r.connection()
	if err != nil {
		return retry{wait: RescanEvery}
	}
	ct, err := connectTarget(conn, m, st.spec, connectQuery(st.spec.Connect.Query))
	if err != nil {
		return retry{wait: RetryRefused}
	}
	t0 := r.h.c.Clock.Now()
	var up *outbound.Upgraded
	var secrets [][]byte // every credential value the stream's messages are scanned for
	defer func() { clearAll(secrets) }()
	switch st.spec.Mechanism {
	case manifest.StreamSocketMode:
		r.noteCredential(st.slot)
		dial, connectSecrets, rt, ok := r.socketURL(ctx, st, conn, m, ct)
		secrets = append(secrets, connectSecrets...)
		if !ok {
			return rt
		}
		// The ticket is a secret of the connection while the session lives: every answer of the connection (a poll
		// of the same app, an op call) is scanned for it, as this session's messages are.
		defer r.h.c.Outbound.Conceal(conn.ID, ticketValues(dial)...)()
		up, err = r.h.c.Outbound.Upgrade(ctx, verify.Call{Grant: r.use(), Record: conn, Manifest: m, Slot: st.slot, For: r.consumers(),
			Method: http.MethodGet, URL: dial}, false)
	default:
		up, err = r.h.c.Outbound.Upgrade(ctx, verify.Call{Grant: r.use(), Record: conn, Manifest: m, Slot: st.slot, For: r.consumers(),
			Method: http.MethodGet, URL: ct.String()}, true)
	}
	if r.notPermitted(err) {
		return retry{told: true}
	}
	if err != nil {
		return r.refusedConnect(ctx, outbound.UpgradeStatus(err), nil)
	}
	// Every secret value of the connection as of the connect: its slots' credentials (a message that echoes the
	// read credential is scanned as the poll's answer would be) and the ticket, concealed above for the session.
	// Each message is also scanned for the connection's values as stored then (deliver), so a slot rotated
	// mid-session is covered without a reconnect.
	secrets = append(secrets, up.Injected...)
	var last atomic.Int64
	last.Store(r.h.c.Clock.Now().UnixNano())
	ws := newWSConn(up.Conn, pollspec.MaxStreamMessage)
	ws.onFrame = func() { last.Store(r.h.c.Clock.Now().UnixNano()) }
	defer ws.close()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.keepalive(sctx, ws, &last)
	go func() { <-sctx.Done(); ws.close() }() // unblocks the read below
	if st.spec.Mechanism == manifest.StreamSocketMode {
		go func() { // the app-level token changed: end the session (the app's attached runners reconnect too)
			select {
			case <-sctx.Done():
			case <-r.credCh:
				cancel()
			}
		}()
	}

	s := &socket{r: r, st: st, ws: ws, secrets: secrets, acct: conn.Account, t0: t0}
	if st.spec.Mechanism != manifest.StreamSocketMode {
		s.markUp()
	} else {
		// Until the hello, the socket is not up; a socket that never greets is closed.
		go func() {
			t := r.h.c.Clock.NewTimer(helloTimeout)
			defer t.Stop()
			select {
			case <-sctx.Done():
			case <-t.C():
				if !s.isUp.Load() {
					ws.close()
				}
			}
		}()
		defer func() {
			if s.app != "" {
				r.h.reg.releaseApp(m.Manifest.ID, s.app, r.owner)
			}
		}()
	}
	for {
		op, msg, err := ws.next()
		if err != nil || sctx.Err() != nil {
			return retry{up: s.isUp.Load()}
		}
		if op != opText {
			continue
		}
		rt, done := s.handle(ctx, m, msg)
		if done {
			return rt
		}
	}
}

// attached serves the runner's sources from another connection's socket of the same app until that socket's session
// ends, ctx does, or the runner's own stream credential changes (checkCredential: it detaches, and its next
// session's hello validates the new one): the sources are told the stream is up (with a gap: nothing reached them
// before), and the holder offers them every message it reads (deliver).
func (r *runner) attached(ctx context.Context, a *attachment) {
	defer r.h.reg.leaveApp(a.connector, a.app, r)
	r.setStatus("", "", 0)
	gap := delivery{acct: a.acct, status: http.StatusSwitchingProtocols, t0: a.t0}
	r.up(&gap)
	r.flushGaps(gap)
	select {
	case <-ctx.Done():
	case <-a.gone:
	case <-r.credCh:
	}
}

// connectQuery renders a connect request's fixed query (socket streams have no cursor placeholders).
func connectQuery(q map[string]string) string {
	if len(q) == 0 {
		return ""
	}
	v := url.Values{}
	for k, s := range q {
		v.Set(k, s)
	}
	return v.Encode()
}

// socketURL makes socket mode's connect call and checks the URL it returns. The URL's query is a single-use
// ticket: it is never logged or put in an error; only the dial request carries it.
func (r *runner) socketURL(ctx context.Context, st stream, conn brokerlocal.ConnectionRecord, m *state.Manifest, ct netguard.Target) (string, [][]byte, retry, bool) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := r.h.c.Outbound.Do(cctx, verify.Call{Grant: r.use(), Record: conn, Manifest: m, Slot: st.slot, For: r.consumers(), Method: st.spec.Connect.Method,
		URL: ct.String(), Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		MaxResponseBytes: 64 << 10})
	if err != nil {
		return "", nil, retry{told: r.notPermitted(err)}, false
	}
	// The connect call's credential (the app-level token) is kept for the session's leak scan; the caller clears it.
	secrets := resp.Injected
	if resp.Status != http.StatusOK {
		return "", secrets, r.refusedConnect(ctx, resp.Status, resp.Header), false
	}
	doc, err := pollspec.DecodeMessage(resp.Body)
	if err != nil {
		return "", secrets, retry{}, false
	}
	raw, ok := stringAt(doc, st.spec.Connect.URLPointer)
	if !ok {
		// An error answer (a revoked token, a token of the wrong type) carries no URL.
		r.setStatus(watch.StateFailing, ReasonUnauthorized, 0)
		return "", secrets, retry{wait: RetryRefused}, false
	}
	dial, ok := checkSocketURL(raw, conn.Fence[st.slot], ct)
	if !ok {
		r.h.c.Log.Warn("streams: socket url outside the stream slot's fence; not dialed", "con", conn.ID, "stream", st.key.stream)
		r.setStatus(watch.StateFailing, ReasonURLOutsideFence, 0)
		return "", secrets, retry{wait: RetryRefused}, false
	}
	return dial, secrets, retry{}, true
}

// ticketValues returns the secret parts of a socket URL to dial: its whole raw query as one value (the manifest's
// contract: the query is a single-use ticket; only that exact string matches, so the app_id inside it is never
// redacted on its own) and the value of its "ticket" parameter. Other parameters' values (Slack's app_id) are not
// concealed alone: they are not secret, and redacting them would alter pages that name them.
func ticketValues(dial string) [][]byte {
	u, err := url.Parse(dial)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	out := [][]byte{[]byte(u.RawQuery)}
	if t := u.Query().Get("ticket"); t != "" {
		out = append(out, []byte(t))
	}
	return out
}

// checkSocketURL checks a socket URL a connect call returned and returns the https URL to dial (with the ticket
// query): wss only, no user info or fragment, its https form (same host, port and path) inside fence and not the
// connect call's own URL.
func checkSocketURL(raw string, fence []brokerlocal.FenceEntry, connect netguard.Target) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.User != nil || u.Host == "" || u.Fragment != "" || u.Opaque != "" {
		return "", false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	t, err := netguard.ParseURL("https://" + u.Host + path)
	if err != nil || !brokerlocal.InFence(fence, t) {
		return "", false
	}
	if t.Host == connect.Host && t.Port == connect.Port && t.Path == connect.Path {
		return "", false
	}
	t.RawQuery = u.RawQuery
	return t.String(), true
}

// refusedConnect reports a connect request the service refused and returns when to try again.
func (r *runner) refusedConnect(_ context.Context, status int, h http.Header) retry {
	switch status {
	case http.StatusUnauthorized:
		r.setStatus(watch.StateFailing, ReasonUnauthorized, 0)
		return retry{wait: RetryRefused}
	case http.StatusForbidden:
		r.setStatus(watch.StateFailing, ReasonForbidden, 0)
		return retry{wait: RetryRefused}
	case http.StatusTooManyRequests:
		wait := MaxBackoff
		if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
			wait = min(time.Duration(s)*time.Second, time.Hour)
		}
		r.setStatus(watch.StateDegraded, ReasonRetryAfter, 0)
		return retry{wait: max(wait, MinBackoff)}
	}
	return retry{}
}

func stringAt(doc any, ptr string) (string, bool) {
	v, ok := pollspec.StreamTarget(doc, ptr)
	if ok {
		return v, true
	}
	// A URL may be longer than a target: read it directly.
	m, _ := doc.(map[string]any)
	if m == nil || !strings.HasPrefix(ptr, "/") || strings.Count(ptr, "/") != 1 {
		return "", false
	}
	s, ok := m[ptr[1:]].(string)
	return s, ok && s != ""
}

// keepalive pings the socket every PingEvery and closes it when no frame came for ReadTimeout.
func (r *runner) keepalive(ctx context.Context, ws *wsConn, last *atomic.Int64) {
	for {
		t := r.h.c.Clock.NewTimer(PingEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
		if r.h.c.Clock.Now().Sub(time.Unix(0, last.Load())) >= ReadTimeout || ws.ping() != nil {
			ws.close()
			return
		}
	}
}

// socket is one open socket's state.
type socket struct {
	r       *runner
	st      stream
	ws      *wsConn
	secrets [][]byte
	acct    string
	t0      time.Time
	app     string // socket mode: the app the hello named
	isUp    atomic.Bool
}

func (s *socket) markUp() {
	if s.isUp.Swap(true) {
		return
	}
	s.r.setStatus("", "", 0)
	gap := delivery{acct: s.acct, status: http.StatusSwitchingProtocols, t0: s.t0}
	s.r.up(&gap)
	s.r.flushGaps(gap)
}

// handle processes one text message; done ends the session.
func (s *socket) handle(ctx context.Context, m *state.Manifest, msg []byte) (retry, bool) {
	doc, err := pollspec.DecodeMessage(msg)
	if err != nil {
		s.r.dropped(1)
		return retry{}, false
	}
	if s.st.spec.Mechanism == manifest.StreamSocketMode {
		typ, _ := pollspec.StreamTarget(doc, ptrType)
		switch typ {
		case typeHello:
			if s.isUp.Load() {
				return retry{}, true // a second hello: not the protocol (and never a second app claim)
			}
			app, ok := pollspec.StreamTarget(doc, ptrHelloApp)
			if !ok {
				return retry{wait: RetryRefused}, true
			}
			s.r.h.c.Scheduler.StreamApp(ctx, s.r.key.con, s.r.token(), app)
			own, gone := s.r.h.reg.joinApp(m.Manifest.ID, app, s.r)
			if !own {
				// Another connection's socket streams with this app: this one closes (Slack would deliver each
				// event to one of the two) and the runner's sources are served by that socket.
				return retry{up: true, att: &attachment{connector: m.Manifest.ID, app: app, gone: gone, acct: s.acct,
					t0: s.t0}}, true
			}
			s.app = app
			s.markUp()
			return retry{}, false
		case typeDisconn:
			// The service asks for a new socket: reconnect, promptly after a stable session, else with backoff (a
			// service that greets and disconnects at once is not reconnected to every second).
			return retry{up: true}, true
		}
		if !s.isUp.Load() {
			return retry{}, true // an envelope before the hello: not the protocol
		}
		if s.st.spec.Ack != "" {
			if id, ok := pollspec.StreamTarget(doc, s.st.spec.Ack); ok {
				// Acknowledged on receipt: the broker owns the message now (a crash loses it; the reconcile poll
				// and the gap mark cover that).
				ack, _ := json.Marshal(map[string]string{"envelope_id": id})
				if err := s.ws.writeText(ack); err != nil {
					return retry{up: true}, true
				}
			}
		}
		if app, _ := pollspec.StreamTarget(doc, ptrEnvApp); app != s.app {
			s.r.dropped(1) // an envelope for another app: never passed on
			return retry{}, false
		}
	}
	if ev := s.st.spec.Events; ev != nil {
		typ, ok := pollspec.StreamTarget(doc, ev.Pointer)
		if !ok || !containsString(ev.Types, typ) {
			return retry{}, false // no change: typing, presence, hellos
		}
	}
	peers := []*runner{s.r}
	if s.app != "" {
		peers = s.r.h.reg.peers(m.Manifest.ID, s.app, s.r)
	}
	s.r.deliver(peers, s.st, doc, msg, s.secrets, http.StatusSwitchingProtocols, s.t0)
	return retry{}, false
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// deliver passes one message through the target filter of every runner in peers (the socket's own first, then the
// runners of other connections attached to its app's socket) and queues it for every source it is for, each with
// its own connection's ceiling, account and receipt. The message is queued per source (enqueue), so a slow source
// never holds the socket or the other sources. A message no source is for is counted once.
func (r *runner) deliver(peers []*runner, st stream, doc any, msg []byte, secrets [][]byte, status int, t0 time.Time) {
	// Every copy is scanned for the session's values and for every peer connection's as stored now (rotated since
	// the connect): a message that echoes one connection's credential is redacted in each copy, whichever
	// connection's sources it reaches.
	scan := slices.Clone(secrets)
	var stored [][]byte
	defer func() { clearAll(stored) }()
	for _, p := range peers {
		stored = append(stored, r.h.c.Outbound.ConnectionSecrets(r.baseCtx(), p.key.con)...)
	}
	scan = append(scan, stored...)
	n := 0
	for _, p := range peers {
		n += p.deliverOwn(st, doc, msg, scan, status, t0)
	}
	if n == 0 {
		r.dropped(1)
	}
}

// deliverOwn queues a message for the runner's own sources it is for (match) and returns how many there were; the
// queued copy is scanned for secrets (deliver's: the session's and every peer connection's).
func (r *runner) deliverOwn(st stream, doc any, msg []byte, secrets [][]byte, status int, t0 time.Time) int {
	conn, m, err := r.connection()
	if err != nil {
		return 0
	}
	to, unnamed := r.matchMessage(r.sources(), conn, m, st, doc)
	r.notNamed(unnamed, conn.Account, status, t0)
	if len(to) == 0 {
		return 0
	}
	body := r.scan(secrets, msg)
	if len(body) > watchwire.MaxPageBytes {
		for _, s := range to {
			r.markGap(s.rec.ID)
			r.enqueue(s, delivery{acct: conn.Account, status: status, t0: t0}) // the gap, reported at once
		}
		r.dropped(1)
		return len(to)
	}
	for _, s := range to {
		r.enqueue(s, delivery{pages: [][]byte{body}, acct: conn.Account, status: status, t0: t0})
	}
	return len(to)
}
