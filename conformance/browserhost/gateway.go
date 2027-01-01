package browserhost

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/pkg/clock"
)

// FakeGateway follows the gateway's side of the rules, for one host. It asks nobody whether something is allowed.
type FakeGateway struct {
	clock  *clock.Fake
	url    string
	client *http.Client
	ca     *x509.Certificate
	// enrolment is its side of a worker's enrolment and renewals (enrolment.go).
	enrolment *enrolment

	mu   sync.Mutex
	conn *hostConn          // the newest; nil: none
	said []*v1.ProfileState // in the last Hello

	// In the database.
	profiles map[string]*gatewayProfile
	sessions map[string]*session
	viewers  map[string]bool // may go on watching
	stored   []uint64

	// Lost in a restart.
	pending  map[uint64]*pending
	question uint64

	opened  int    // for ids that are never used twice, also after a restore
	stream  uint64 // the last stream id
	waiting map[uint64]*waiting
	wrong   string // the rule it breaks, in TestWrongFakes
}

type hostConn struct {
	send func(*v1.GatewayFrame) error
	end  context.CancelFunc
	ctx  context.Context
	link []byte // new for each Connect; the Opens on it carry it
}

type gatewayProfile struct {
	want     *v1.Want
	current  *session
	queue    []*session
	leaseEnd time.Time
	unsure   bool // a browser may run that the gateway doesn't know of
}

type session struct {
	id, profile string
	state       State
	started     bool // a browser has run for it
	lost        bool // its access is gone
}

type pending struct {
	profile string
	number  uint64
	answer  chan string // closed: none
}

// NewFakeGateway starts a gateway that knows the profiles "p" and "q".
func NewFakeGateway(t *testing.T, c *clock.Fake) *FakeGateway {
	g := &FakeGateway{clock: c, sessions: map[string]*session{}, viewers: map[string]bool{}, pending: map[uint64]*pending{}, waiting: map[uint64]*waiting{},
		profiles: map[string]*gatewayProfile{}, enrolment: newEnrolment(t)}
	for _, id := range []string{"p", "q"} {
		g.profiles[id] = &gatewayProfile{want: &v1.Want{ProfileId: id, Number: 1, State: &v1.Want_Stopped{Stopped: &v1.Stopped{}}}}
	}
	g.url, g.client, g.ca = serveGateway(t, g)
	return g
}

// CA is the certificate that a host has to trust, for a host that isn't a test of this process: its HTTP client then can't
// be Address's.
func (g *FakeGateway) CA() *x509.Certificate { return g.ca }

// Said is what the host said of its profiles in the last Hello, for tests of a real worker.
func (g *FakeGateway) Said() []*v1.ProfileState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.said)
}

// Profiles implements Gateway.
func (g *FakeGateway) Profiles() (p, q string) { return "p", "q" }

// Address implements Gateway.
func (g *FakeGateway) Address() (string, *http.Client) { return g.url, g.client }

// Connect is one connection of the host.

// RenewCertificate renews the certificate of the worker that enrolled (enrolment.go).
func (g *FakeGateway) RenewCertificate(ctx context.Context, req *connect.Request[v1.RenewCertificateRequest]) (*connect.Response[v1.RenewCertificateResult], error) {
	return g.enrolment.renew(req, peerOf(ctx))
}

func (g *FakeGateway) Connect(ctx context.Context, s *connect.BidiStream[v1.HostFrame, v1.GatewayFrame]) error {
	if err := g.enrolment.inDate(ctx); err != nil {
		return err
	}
	f, err := s.Receive()
	if err != nil {
		return err
	}
	if f.GetHello() == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("no hello"))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &hostConn{send: s.Send, end: cancel, ctx: ctx, link: make([]byte, 16)}
	_, _ = rand.Read(c.link)
	g.mu.Lock()
	g.disconnect()
	g.conn = c
	g.hello(f.GetHello())
	g.mu.Unlock()
	go func() {
		defer cancel()
		for {
			f, err := s.Receive()
			if err != nil {
				return
			}
			g.mu.Lock()
			if g.conn != c {
				g.mu.Unlock()
				return
			}
			g.handle(f)
			g.mu.Unlock()
		}
	}()
	<-ctx.Done()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conn == c {
		g.disconnect()
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("replaced or gone"))
}

// disconnect forgets the connection and every question asked on it.
func (g *FakeGateway) disconnect() {
	if g.conn != nil {
		g.conn.end()
		g.conn = nil
	}
	for _, p := range g.pending {
		close(p.answer)
	}
	clear(g.pending)
	for _, w := range g.waiting {
		close(w.refused)
	}
	clear(g.waiting)
}

func (g *FakeGateway) say(f *v1.GatewayFrame) {
	if g.conn != nil {
		_ = g.conn.send(f) // a broken connection ends by itself
	}
}

func (g *FakeGateway) hello(h *v1.Hello) {
	g.said = h.GetProfiles()
	on := map[string]*v1.ProfileState{}
	for _, p := range h.GetProfiles() {
		on[p.GetProfileId()] = p
	}
	for id, p := range g.profiles {
		have := on[id]
		none := have.GetPresence() == v1.Presence_PRESENCE_NONE
		switch s := p.current; {
		case have.GetNumber() > p.want.GetNumber() && g.wrong != staysBehind:
			// Restored from a backup. The approvals of those that wait may be used up.
			for _, s := range p.queue {
				s.state = Ended
			}
			p.queue = nil
			g.stop(p, have.GetNumber())
		case none && (s != nil && s.state == Ending || p.unsure):
			g.finish(p)
		case s != nil && s.state != Ending && s.started && have.GetSessionId() != s.id, // it had a browser and has none now
			// The same, but the host's word that it ran got lost.
			p.want.GetRunning() != nil && have.GetNumber() == p.want.GetNumber() && have.GetSessionId() == "":
			if none {
				g.finish(p)
			} else {
				g.end(s)
			}
		case have.GetNumber() == p.want.GetNumber() && g.wrong == trustsEqualNumber:
			g.reached(p, 0)
		default:
			g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: p.want}})
		}
	}
}

func (g *FakeGateway) handle(f *v1.HostFrame) {
	switch f := f.GetFrame().(type) {
	case *v1.HostFrame_Reached:
		if p := g.profiles[f.Reached.GetProfileId()]; p != nil && p.want.GetNumber() == f.Reached.GetNumber() {
			g.reached(p, f.Reached.GetFailure())
		}
	case *v1.HostFrame_Renew:
		r := &v1.RenewResult{RequestId: f.Renew.GetRequestId()}
		lost := g.renew(f.Renew)
		if lost == nil {
			r.Lease = durationpb.New(Lease)
		}
		g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: r}})
		if lost != nil && lost.lost {
			g.end(lost)
		}
	case *v1.HostFrame_Token:
		if p := g.pending[f.Token.GetRequestId()]; p != nil {
			delete(g.pending, f.Token.GetRequestId())
			if t := f.Token.GetToken(); t != "" && (g.profiles[p.profile].want.GetNumber() == p.number || g.wrong == givesEarlierToken) {
				p.answer <- t
			}
			close(p.answer)
		}
	case *v1.HostFrame_View:
		if p := g.pending[f.View.GetRequestId()]; p != nil {
			delete(g.pending, f.View.GetRequestId())
			if l := f.View.GetLink(); l != "" {
				p.answer <- l
			}
			close(p.answer)
		}
	case *v1.HostFrame_Refused:
		if w := g.waiting[f.Refused.GetStreamId()]; w != nil {
			delete(g.waiting, f.Refused.GetStreamId())
			w.refused <- f.Refused.GetReason()
		}
	case *v1.HostFrame_Events:
		g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EventsStored{EventsStored: &v1.EventsStored{Sequence: g.store(f.Events.GetEvents())}}})
	}
}

// store returns the last event that is stored. It stops at one that it refuses: a confirmation covers all before it.
func (g *FakeGateway) store(list []*v1.Event) (last uint64) {
	if n := len(g.stored); n > 0 {
		last = g.stored[n-1]
	}
	for _, e := range list {
		switch n := e.GetSequence(); {
		case n <= last:
		case g.wrong == refusesGap && n > last+1:
			return last
		case g.wrong == refusesLostSession && e.GetSessionId() != "" && g.sessions[e.GetSessionId()] == nil:
			return last
		case g.wrong == refusesUnknownKind && e.GetEvent() == nil:
			return last
		case g.wrong == refusesLostProfile && g.profiles[e.GetProfileId()] == nil:
			return last
		case !g.takes(e):
			if g.wrong != confirmsRefused {
				return last
			}
			last = n
		default:
			g.stored = append(g.stored, n)
			last = n
		}
	}
	return last
}

// takes reports whether an event is stored: also one of a profile or session that the gateway has lost, if the id could be
// kelso's.
func (g *FakeGateway) takes(e *v1.Event) bool {
	if g.profiles[e.GetProfileId()] == nil && !strings.HasPrefix(e.GetProfileId(), "con_") {
		return false
	}
	s := g.sessions[e.GetSessionId()]
	return s == nil || s.profile == e.GetProfileId() || g.wrong == takesOthersSession
}

// renew returns nil when the lease goes on, after storing its end.
func (g *FakeGateway) renew(r *v1.Renew) *session {
	if v, ok := r.GetSubject().(*v1.Renew_ViewerId); ok {
		if g.viewers[v.ViewerId] {
			return nil
		}
		return &session{}
	}
	p := g.profiles[r.GetProfile().GetProfileId()]
	if p == nil || p.current == nil || p.current.lost || p.want.GetRunning() == nil ||
		p.want.GetNumber() != r.GetProfile().GetNumber() && g.wrong != renewsEarlierNumber {
		if p != nil && p.current != nil {
			return p.current
		}
		return &session{}
	}
	p.leaseEnd = g.clock.Now().Add(Lease)
	return nil
}

// change sets a new wanted state: a session under somebody's control, or no browser for nil.
func (g *FakeGateway) change(p *gatewayProfile, run *v1.Running) {
	p.want = &v1.Want{ProfileId: p.want.GetProfileId(), Number: p.want.GetNumber() + 1, State: &v1.Want_Stopped{Stopped: &v1.Stopped{}}}
	if run != nil {
		p.want.State = &v1.Want_Running{Running: run}
	}
	g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: p.want}})
}

func forAgent(session string) *v1.Running {
	return &v1.Running{SessionId: session, Control: &v1.Running_Agent{Agent: &v1.Agent{}}, Hosts: []string{"a.test"}}
}

// reached is the host's word that the profile is in the wanted state, or can't be.
func (g *FakeGateway) reached(p *gatewayProfile, failure v1.Failure) {
	run := p.want.GetRunning()
	switch {
	case failure == v1.Failure_FAILURE_CONFLICT:
		g.stop(p, p.want.GetNumber()) // two contents for one number: whatever ran, nothing goes on
	case p.current == nil && !p.unsure:
	case run == nil && failure == 0:
		g.finish(p)
	case failure != 0:
		g.finish(p)
	case run.GetAgent() != nil:
		p.current.started, p.current.state = true, Agent
	default:
		p.current.started, p.current.state = true, Person
	}
}

// stop is for a host that has something else than the gateway knows of. It ends the current session with a state above
// the host's number. The host may have a browser that the gateway doesn't remember.
func (g *FakeGateway) stop(p *gatewayProfile, above uint64) {
	p.unsure = true
	if p.current != nil {
		p.current.state = Ending
	}
	p.want = &v1.Want{ProfileId: p.want.GetProfileId(), Number: above}
	g.change(p, nil)
}

// end asks for the browser to be stopped. The session has ended when that is certain.
func (g *FakeGateway) end(s *session) {
	p := g.profiles[s.profile]
	switch {
	case s.state == Ended || s.state == Ending:
	case p.current != s:
		p.queue = slices.DeleteFunc(p.queue, func(o *session) bool { return o == s })
		s.state = Ended
	default:
		s.state = Ending
		g.change(p, nil)
	}
}

// finish is called when the browser of the current session is certainly gone.
func (g *FakeGateway) finish(p *gatewayProfile) {
	if p.current != nil {
		p.current.state = Ended
	}
	p.current, p.leaseEnd, p.unsure = nil, time.Time{}, false
	if len(p.queue) > 0 {
		g.next(p)
	} else if p.want.GetRunning() != nil {
		g.change(p, nil)
	}
}

func (g *FakeGateway) next(p *gatewayProfile) {
	p.current, p.queue = p.queue[0], p.queue[1:]
	g.change(p, forAgent(p.current.id))
}

// Tick implements Gateway: a lease that has run out ends access without the host's word. The profile waits for that word.
func (g *FakeGateway) Tick() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, p := range g.profiles {
		if p.current != nil && !p.leaseEnd.IsZero() && !g.clock.Now().Before(p.leaseEnd) {
			if g.wrong == freesAfterLease {
				g.finish(p)
			} else {
				g.end(p.current)
			}
		}
	}
}

// Open implements Gateway.
func (g *FakeGateway) Open(profile string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.opened++
	s := &session{id: fmt.Sprintf("session-%d", g.opened), profile: profile, state: Waiting}
	g.sessions[s.id] = s
	p := g.profiles[profile]
	p.queue = append(p.queue, s)
	if p.current == nil && !p.unsure {
		g.next(p)
	}
	return s.id
}

// End implements Gateway.
func (g *FakeGateway) End(session string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.end(g.sessions[session])
}

// TakeOver implements Gateway.
func (g *FakeGateway) TakeOver(session, viewer string) {
	g.control(session, &v1.Running{SessionId: session, Control: &v1.Running_ViewerId{ViewerId: viewer}, Hosts: []string{"a.test"}})
}

// HandBack implements Gateway.
func (g *FakeGateway) HandBack(session string) { g.control(session, forAgent(session)) }

func (g *FakeGateway) control(session string, run *v1.Running) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.sessions[session]; s.state == Agent || s.state == Person {
		g.change(g.profiles[s.profile], run)
	}
}

// Lose implements Gateway.
func (g *FakeGateway) Lose(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.viewers, id)
	if s := g.sessions[id]; s != nil {
		s.lost = true
	}
}

// Token implements Gateway.
func (g *FakeGateway) Token(session string) (string, error) {
	g.mu.Lock()
	s := g.sessions[session]
	p := g.profiles[s.profile]
	if s.state != Agent || p.want.GetRunning().GetAgent() == nil {
		g.mu.Unlock()
		return "", errors.New("the agent isn't in control")
	}
	held := &v1.Held{ProfileId: s.profile, Number: p.want.GetNumber()}
	return g.request(held, func(id uint64) *v1.GatewayFrame {
		return &v1.GatewayFrame{Frame: &v1.GatewayFrame_Token{Token: &v1.TokenRequest{RequestId: id, Profile: held}}}
	})
}

// View implements Gateway.
func (g *FakeGateway) View(profile, viewer string) error {
	g.mu.Lock()
	g.viewers[viewer] = true
	_, err := g.request(&v1.Held{ProfileId: profile}, func(id uint64) *v1.GatewayFrame {
		return &v1.GatewayFrame{Frame: &v1.GatewayFrame_View{View: &v1.ViewRequest{RequestId: id, ViewerId: viewer, ProfileId: profile}}}
	})
	return err
}

// request asks the host something and waits for the answer. It is called with the lock held, and gives it back.
func (g *FakeGateway) request(about *v1.Held, frame func(uint64) *v1.GatewayFrame) (string, error) {
	if g.conn == nil {
		g.mu.Unlock()
		return "", errors.New("the host isn't connected")
	}
	g.question++
	p := &pending{profile: about.GetProfileId(), number: about.GetNumber(), answer: make(chan string, 1)}
	g.pending[g.question] = p
	g.say(frame(g.question))
	g.mu.Unlock()
	if a, ok := <-p.answer; ok {
		return a, nil
	}
	return "", errors.New("the host gave no answer that counts")
}

// EndView implements Gateway.
func (g *FakeGateway) EndView(viewer string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.viewers, viewer)
	g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EndView{EndView: &v1.EndView{ViewerId: viewer}}})
}

// State implements Gateway.
func (g *FakeGateway) State(session string) State {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions[session].state
}

// Stored implements Gateway.
func (g *FakeGateway) Stored() []uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.stored)
}

// Restart implements Gateway.
func (g *FakeGateway) Restart() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.disconnect()
}

// Backup implements Gateway.
func (g *FakeGateway) Backup() (restore func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	sessions := map[string]*session{}
	for id, s := range g.sessions {
		c := *s
		sessions[id] = &c
	}
	profiles := map[string]*gatewayProfile{}
	for id, p := range g.profiles {
		c := &gatewayProfile{want: p.want, leaseEnd: p.leaseEnd, unsure: p.unsure}
		if p.current != nil {
			c.current = sessions[p.current.id]
		}
		for _, s := range p.queue {
			c.queue = append(c.queue, sessions[s.id])
		}
		profiles[id] = c
	}
	viewers, stored := maps.Clone(g.viewers), slices.Clone(g.stored)
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.disconnect()
		g.profiles, g.sessions, g.viewers, g.stored = profiles, sessions, viewers, stored
	}
}
