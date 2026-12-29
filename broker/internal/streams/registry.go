package streams

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// registry holds what must be unique per broker: a stream credential's service-side identity (a Slack app: Slack
// sends each event of an app to one of its sockets, whichever connection opened it, so the app's connections share
// one socket) and a bot's update consumer (a bot's getUpdates has one consumer: a second ends the first with 409).
type registry struct {
	mu   sync.Mutex
	apps map[string]*appSocket // "<connector>\x00<app id>" → the app's shared socket
	bots map[string]*bot       // "<connector>\x00<account>" → the bot's long-poll state
	// unpinned counts op requests in flight on a long-poll route, per connector, of connections whose account
	// isn't pinned: they may be any bot's, so they count as interfering with every hold of that connector.
	unpinned map[string]int
}

// owner is one stream runner of a connection: a runner that ends releases only its own claims, so a runner of the
// same connection started meanwhile keeps its claim.
type owner struct {
	con string
	run uint64
}

// appSocket is a service app's socket on the broker: the runner whose session holds it, and the runners of other
// connections attached to it (their own stream credential's hello named the same app). Every message the socket
// reads is offered to the sources of each of them.
type appSocket struct {
	owner    owner
	run      *runner
	attached map[*runner]bool
	gone     chan struct{} // closed when the owner's session ends: the attached runners connect again
}

type bot struct {
	owner    owner // the runner whose stream holds the bot's updates (zero when none does)
	holding  bool  // a held request of the stream is in flight
	interfer bool  // an op request on the stream's route ran while the held request was in flight
	inflight int   // op requests on the stream's route in flight now
}

func newRegistry() *registry {
	return &registry{apps: map[string]*appSocket{}, bots: map[string]*bot{}, unpinned: map[string]int{}}
}

func key(connector, id string) string { return connector + "\x00" + id }

// joinApp records that run's session streams with a service app: it holds the app's socket when no session does
// (own), else it is attached to the holder's socket until gone is closed. A newer runner of the holder's own
// connection takes the socket over (the older one is ending).
func (r *registry) joinApp(connector, app string, run *runner) (own bool, gone <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := key(connector, app)
	a := r.apps[k]
	if a == nil || a.owner.con == run.owner.con {
		next := &appSocket{owner: run.owner, run: run, attached: map[*runner]bool{}, gone: make(chan struct{})}
		if a != nil {
			next.attached = a.attached
			next.gone = a.gone
		}
		r.apps[k] = next
		return true, next.gone
	}
	a.attached[run] = true
	return false, a.gone
}

// releaseApp ends the session of o on a service app's socket: the runners attached to it are told (gone).
func (r *registry) releaseApp(connector, app string, o owner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k := key(connector, app); r.apps[k] != nil && r.apps[k].owner == o {
		close(r.apps[k].gone)
		delete(r.apps, k)
	}
}

// leaveApp detaches run from a service app's socket.
func (r *registry) leaveApp(connector, app string, run *runner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.apps[key(connector, app)]; a != nil {
		delete(a.attached, run)
	}
}

// peers returns the runners a message of the app's socket is offered to: the holder's, then the attached ones in
// connection order. run alone when the app holds no socket or another connection holds it. The holder is matched
// by connection, not runner: while a newer runner of the holder's connection takes the socket over (joinApp), the
// older one's socket is still open and Slack may deliver to either, so the attached runners get what both read.
func (r *registry) peers(connector, app string, run *runner) []*runner {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.apps[key(connector, app)]
	if a == nil || a.owner.con != run.owner.con {
		return []*runner{run}
	}
	out := []*runner{run}
	for p := range a.attached {
		out = append(out, p)
	}
	slices.SortFunc(out[1:], func(x, y *runner) int { return compare(x.key.con, y.key.con) })
	return out
}

func (r *registry) botLocked(connector, account string) *bot {
	k := key(connector, account)
	b := r.bots[k]
	if b == nil {
		b = &bot{}
		r.bots[k] = b
	}
	return b
}

// claimBot records that o's stream is the bot's update consumer; false when another connection's stream is.
func (r *registry) claimBot(connector, account string, o owner) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.botLocked(connector, account)
	if b.owner.con != "" && b.owner.con != o.con {
		return false
	}
	b.owner = o
	return true
}

// releaseBot ends o's claim on a bot.
func (r *registry) releaseBot(connector, account string, o owner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.bots[key(connector, account)]; b != nil && b.owner == o {
		b.owner, b.holding, b.interfer = owner{}, false, false
	}
}

// streaming reports whether a stream holds the bot's updates: by the bot's account, or, for a connection whose
// account isn't pinned yet, by the connection.
func (r *registry) streaming(connector, account, con string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if account != "" {
		if b := r.bots[key(connector, account)]; b != nil && b.owner.con != "" {
			return true
		}
	}
	for _, b := range r.bots {
		if b.owner.con == con {
			return true
		}
	}
	return false
}

// beginHold marks the stream's held request as in flight; endHold returns whether an op request on the stream's
// route ran meanwhile (its 409 is the broker's own doing, never source.failing).
func (r *registry) beginHold(connector, account string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.botLocked(connector, account)
	b.holding, b.interfer = true, b.inflight > 0 || r.unpinned[connector] > 0
}

func (r *registry) endHold(connector, account string) (interfered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.botLocked(connector, account)
	interfered = b.interfer || b.inflight > 0 || r.unpinned[connector] > 0
	b.holding, b.interfer = false, false
	return interfered
}

// opStart and opEnd bracket an op request on a long-poll stream's route. account "" (a connection whose account
// isn't pinned) interferes with every hold of the connector.
func (r *registry) opStart(connector, account string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if account == "" {
		r.unpinned[connector]++
		for k, b := range r.bots {
			if b.holding && strings.HasPrefix(k, connector+"\x00") {
				b.interfer = true
			}
		}
		return
	}
	b := r.botLocked(connector, account)
	b.inflight++
	if b.holding {
		b.interfer = true
	}
}

func (r *registry) opEnd(connector, account string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if account == "" {
		if r.unpinned[connector] > 0 {
			r.unpinned[connector]--
		}
		return
	}
	if b := r.bots[key(connector, account)]; b != nil && b.inflight > 0 {
		b.inflight--
	}
}

// Guard is the executor's outbound: a call on a long-poll stream's connect route is refused before sending while a
// stream holds that bot's updates, and is counted otherwise,
// so a 409 it causes on the stream is known to be the broker's own. The host that streams is given the guard
// (Config.Guard), so both see the same streams.
type Guard struct {
	next verify.Outbound
	reg  *registry
}

// NewGuard wraps the broker's outbound for the executor.
func NewGuard(next verify.Outbound) *Guard { return &Guard{next: next, reg: newRegistry()} }

// Do implements verify.Outbound.
func (g *Guard) Do(ctx context.Context, c verify.Call) (*verify.Response, error) {
	if c.Manifest == nil {
		return g.next.Do(ctx, c)
	}
	m := c.Manifest.Manifest
	for _, st := range m.Streams {
		if st.Mechanism != manifest.StreamLongPoll || st.Connect == nil || !onConnectRoute(c, st) {
			continue
		}
		if g.reg.streaming(m.ID, c.Record.Account, c.Record.ID) {
			return nil, &verify.OutboundError{Code: grant.RefusalConflict, Sent: false, Err: errBotStreamed}
		}
		g.reg.opStart(m.ID, c.Record.Account)
		defer g.reg.opEnd(m.ID, c.Record.Account)
		break
	}
	return g.next.Do(ctx, c)
}

var (
	_ verify.FileOutbound   = (*Guard)(nil)
	_ verify.UploadOutbound = (*Guard)(nil)
)

// onAnyConnectRoute reports whether c is on the connect route of one of its manifest's long-poll streams.
func onAnyConnectRoute(c verify.Call) bool {
	if c.Manifest == nil {
		return false
	}
	for _, st := range c.Manifest.Manifest.Streams {
		if st.Mechanism == manifest.StreamLongPoll && st.Connect != nil && onConnectRoute(c, st) {
			return true
		}
	}
	return false
}

// errFileOnConnect is the refusal of a file step on a stream's connect route.
var errFileOnConnect = errorString("a file step on a stream's connect route")

// Download implements verify.FileOutbound: a file step goes to the wrapped outbound, which must run file steps (the
// executor refuses them otherwise). No stream's connect route is a file or upload route (the executor matched the
// step to one); a step that lands on one anyway is refused before sending, streaming or not, rather than let a
// second consumer of a bot's updates through uncounted.
func (g *Guard) Download(ctx context.Context, c verify.FileCall) (*verify.FileResponse, error) {
	if onAnyConnectRoute(c.Call) {
		return nil, &verify.OutboundError{Code: grant.RefusalConflict, Sent: false, Err: errFileOnConnect}
	}
	fo, ok := g.next.(verify.FileOutbound)
	if !ok {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: false, Err: errNoFiles}
	}
	return fo.Download(ctx, c)
}

// Upload implements verify.UploadOutbound, as Download does for an upload step.
func (g *Guard) Upload(ctx context.Context, c verify.UploadCall) (*verify.Response, error) {
	if onAnyConnectRoute(c.Call) {
		return nil, &verify.OutboundError{Code: grant.RefusalConflict, Sent: false, Err: errFileOnConnect}
	}
	uo, ok := g.next.(verify.UploadOutbound)
	if !ok {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: false, Err: errNoFiles}
	}
	return uo.Upload(ctx, c)
}

// errNoFiles is the failure of a file step on an outbound that runs none.
var errNoFiles = errorString("the outbound runs no file steps")

// errBotStreamed is the conflict's cause.
var errBotStreamed = errorString("the bot's updates are read by its watch")

type errorString string

func (e errorString) Error() string { return string(e) }

// onConnectRoute reports whether a call goes to a stream's connect route: the same method and the same URL path
// on the same host as the stream's connect request for the call's connection (any query).
func onConnectRoute(c verify.Call, st manifest.Stream) bool {
	if c.Method != st.Connect.Method && (c.Method != http.MethodHead || st.Connect.Method != http.MethodGet) {
		return false
	}
	t, err := netguard.ParseURL(c.URL)
	if err != nil {
		return true // unparsable: refuse rather than let a second consumer through
	}
	ct, err := connectTarget(c.Record, c.Manifest, st, "")
	if err != nil {
		return true
	}
	return t.Host == ct.Host && t.Port == ct.Port && t.Path == ct.Path
}
