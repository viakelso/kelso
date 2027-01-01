package browserhost

import (
	"context"
	"crypto/rand"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/clock"
)

// FakeHost follows the rules of a browser host without a browser.
type FakeHost struct {
	clock *clock.Fake

	mu   sync.Mutex
	send func(*v1.HostFrame) error // nil: not connected
	seen uint64                    // the highest request on this connection
	cut  context.CancelFunc        // ends the connection, also one that is still being made
	// since is when the first question was asked that no answer came after, on this connection. Zero: none.
	since time.Time

	// On disk.
	profiles map[string]*hostProfile
	started  map[string]bool // every session a browser was started for
	events   []*v1.Event     // not stored by the gateway yet
	sequence uint64
	old      bool // an old copy: the gateway has more events than this host has ever made

	// Lost in a crash.
	browsers map[string]*lease // by profile
	viewers  map[string]*lease // by viewer; an ended one stays, as nil
	tokens   map[string]string // by profile
	asked    map[uint64]question
	question uint64
	// confirmed: the gateway has said to this process how many events it has. held waits for that.
	confirmed bool
	held      []*v1.Want

	wrong string // the rule it breaks, in TestWrongFakes
}

type hostProfile struct {
	want    *v1.Want
	failure v1.Failure // how it went
}

type lease struct {
	profile, session    string
	began, asked, until time.Time
}

type question struct {
	browser, viewer string // one of them
	number          uint64
	at              time.Time
}

// NewFakeHost starts a host that keeps connecting to url until the test ends.
func NewFakeHost(t *testing.T, c *clock.Fake, url string, client *http.Client) *FakeHost {
	return newFakeHost(t, c, url, client, "")
}

func newFakeHost(t *testing.T, c *clock.Fake, url string, client *http.Client, wrong string) *FakeHost {
	h := &FakeHost{clock: c, wrong: wrong, profiles: map[string]*hostProfile{}, started: map[string]bool{}}
	h.forget()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			h.connect(ctx, browserhostv1connect.NewLinkClient(client, url))
			time.Sleep(2 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return h
}

func (h *FakeHost) forget() {
	h.browsers, h.viewers, h.tokens = map[string]*lease{}, map[string]*lease{}, map[string]string{}
	h.asked = map[uint64]question{}
	h.confirmed, h.held = false, nil
}

func (h *FakeHost) connect(ctx context.Context, c browserhostv1connect.LinkClient) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := dial(ctx, c)
	h.mu.Lock()
	h.cut = cancel
	hello := &v1.Hello{Version: "0.0.0", FreeSlots: 2}
	for id, p := range h.profiles {
		st := &v1.ProfileState{ProfileId: id, Number: p.want.GetNumber(), Presence: v1.Presence_PRESENCE_NONE}
		if b := h.browsers[id]; b != nil {
			st.SessionId, st.Presence = b.session, v1.Presence_PRESENCE_RUNNING
		}
		hello.Profiles = append(hello.Profiles, st)
	}
	err := s.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: hello}})
	if err == nil {
		h.send, h.seen, h.since = s.Send, 0, time.Time{}
		h.say(&v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: h.events}}})
		for _, b := range h.browsers {
			h.ask(b, "")
		}
		for id, v := range h.viewers {
			if v != nil {
				h.ask(v, id)
			}
		}
	}
	h.mu.Unlock()
	for err == nil {
		var f *v1.GatewayFrame
		if f, err = s.Receive(); err == nil {
			h.mu.Lock()
			if ctx.Err() == nil { // not for a process that has crashed since
				h.handle(f)
			}
			h.mu.Unlock()
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.send = nil
	clear(h.asked) // answers to them may still come, on a later connection
}

func (h *FakeHost) say(f *v1.HostFrame) {
	if h.send != nil {
		_ = h.send(f) // a broken connection ends the loop that reads
	}
}

func (h *FakeHost) handle(f *v1.GatewayFrame) {
	switch f := f.GetFrame().(type) {
	case *v1.GatewayFrame_Want:
		h.want(f.Want)
	case *v1.GatewayFrame_Renewed:
		h.renewed(f.Renewed)
	case *v1.GatewayFrame_Token:
		if !h.first(f.Token.GetRequestId()) {
			return
		}
		r := &v1.TokenResult{RequestId: f.Token.GetRequestId(), Result: &v1.TokenResult_Failure{Failure: v1.Failure_FAILURE_NUMBER}}
		id := f.Token.GetProfile().GetProfileId()
		if p := h.profiles[id]; p != nil && p.want.GetNumber() == f.Token.GetProfile().GetNumber() &&
			p.want.GetRunning().GetAgent() != nil && h.browsers[id] != nil {
			h.tokens[id] = rand.Text()
			r.Result = &v1.TokenResult_Token{Token: h.tokens[id]}
		}
		h.say(&v1.HostFrame{Frame: &v1.HostFrame_Token{Token: r}})
	case *v1.GatewayFrame_View:
		if !h.first(f.View.GetRequestId()) {
			return
		}
		r := &v1.ViewResult{RequestId: f.View.GetRequestId(), Result: &v1.ViewResult_Failure{Failure: v1.Failure_FAILURE_UNKNOWN}}
		id := f.View.GetViewerId()
		if _, had := h.viewers[id]; !had && h.browsers[f.View.GetProfileId()] != nil {
			h.viewers[id] = &lease{profile: f.View.GetProfileId()}
			r.Result = &v1.ViewResult_Link{Link: "https://host.test/#" + rand.Text()}
			h.ask(h.viewers[id], id)
		}
		h.say(&v1.HostFrame{Frame: &v1.HostFrame_View{View: r}})
	case *v1.GatewayFrame_EndView:
		h.viewers[f.EndView.GetViewerId()] = nil
	case *v1.GatewayFrame_EventsStored:
		for len(h.events) > 0 && h.events[0].GetSequence() <= f.EventsStored.GetSequence() {
			h.events = h.events[1:]
		}
		h.confirmed = true
		h.old = h.old || f.EventsStored.GetSequence() > h.sequence && h.wrong != trustsOldCopy
		held := h.held
		h.held = nil
		for _, w := range held {
			h.want(w)
		}
	}
}

// first reports whether a request is new. A repeated one would replace the token that was just handed out.
func (h *FakeHost) first(request uint64) bool {
	if request <= h.seen {
		return false
	}
	h.seen = request
	return true
}

func (h *FakeHost) want(w *v1.Want) {
	id := w.GetProfileId()
	p := h.profiles[id]
	if p == nil {
		p = &hostProfile{}
	}
	switch have := p.want.GetNumber(); {
	case w.GetNumber() < have:
		return
	case w.GetNumber() == have:
		if !proto.Equal(w, p.want) {
			p.failure = v1.Failure_FAILURE_CONFLICT
			if h.wrong != runsOnAfterConflict {
				h.stop(id)
			}
		}
		h.reached(id, w.GetNumber(), p.failure)
		return
	}
	run := w.GetRunning()
	other := h.wrong != keepsOldHosts && !slices.Equal(run.GetHosts(), p.want.GetRunning().GetHosts())
	if !h.confirmed && run != nil && h.browsers[id] == nil && h.wrong != startsUnconfirmed {
		h.held = append(h.held, w)
		return
	}
	h.profiles[id] = p
	p.want, p.failure = w, 0
	delete(h.tokens, id)
	h.prune()
	if b := h.browsers[id]; b != nil && (b.session != run.GetSessionId() || other) {
		h.stop(id)
	}
	if run != nil && h.browsers[id] == nil {
		switch s := run.GetSessionId(); {
		case h.started[s]:
			p.failure = v1.Failure_FAILURE_GONE
		case h.old:
			p.failure = v1.Failure_FAILURE_START
		default:
			if h.wrong == knowsOnlyLastSession {
				clear(h.started)
			}
			h.started[s] = true
			h.browsers[id] = &lease{profile: id, session: s, began: h.clock.Now()}
			if h.wrong == needsNoAnswer {
				h.browsers[id].until = h.clock.Now().Add(Lease)
			}
		}
	}
	h.reached(id, w.GetNumber(), p.failure)
	if b := h.browsers[id]; b != nil {
		h.ask(b, "")
	}
}

func (h *FakeHost) reached(id string, number uint64, failure v1.Failure) {
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: id, Number: number, Failure: failure}}})
}

// stop ends a profile's browser, and everything that needs it.
func (h *FakeHost) stop(id string) {
	delete(h.browsers, id)
	delete(h.tokens, id)
	h.prune()
	for v, l := range h.viewers {
		if l != nil && l.profile == id {
			h.viewers[v] = nil
		}
	}
}

// prune forgets the questions whose answer can't count any more.
func (h *FakeHost) prune() {
	if h.wrong == keepsQuestions {
		return
	}
	maps.DeleteFunc(h.asked, func(_ uint64, q question) bool {
		return h.clock.Now().Sub(q.at) >= Lease || q.viewer != "" && h.viewers[q.viewer] == nil ||
			q.viewer == "" && (h.browsers[q.browser] == nil || h.profiles[q.browser].want.GetNumber() != q.number) &&
				h.wrong != takesLateYes && h.wrong != takesEarlierAnswer
	})
}

// lost is a browser that ended, or never began, although the gateway wants it.
func (h *FakeHost) lost(id string, why v1.Failure) {
	h.stop(id)
	p := h.profiles[id]
	p.failure = why
	h.reached(id, p.want.GetNumber(), p.failure)
}

// ask asks for a new lease for a viewer, or for a browser if viewer is empty.
func (h *FakeHost) ask(l *lease, viewer string) {
	if h.send == nil {
		return
	}
	h.prune()
	h.question++
	l.asked = h.clock.Now()
	if h.since.IsZero() {
		h.since = l.asked
	}
	q := question{viewer: viewer, at: l.asked}
	r := &v1.Renew{RequestId: h.question, Idle: durationpb.New(0)}
	if viewer == "" {
		q.browser, q.number = l.profile, h.profiles[l.profile].want.GetNumber()
		r.Subject = &v1.Renew_Profile{Profile: &v1.Held{ProfileId: q.browser, Number: q.number}}
	} else {
		r.Subject = &v1.Renew_ViewerId{ViewerId: viewer}
	}
	h.asked[h.question] = q
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: r}})
}

func (h *FakeHost) renewed(r *v1.RenewResult) {
	q, ok := h.asked[r.GetRequestId()]
	delete(h.asked, r.GetRequestId())
	if ok {
		h.since = time.Time{}
	}
	l := h.viewers[q.viewer]
	if q.viewer == "" {
		l = h.browsers[q.browser]
	}
	if ok && l == nil && q.viewer == "" && h.wrong == takesLateYes {
		l = &lease{profile: q.browser, session: h.profiles[q.browser].want.GetRunning().GetSessionId()}
		h.browsers[q.browser] = l
	}
	if !ok || l == nil || q.viewer == "" && h.profiles[q.browser].want.GetNumber() != q.number && h.wrong != takesEarlierAnswer {
		return
	}
	length := r.GetLease().AsDuration()
	switch {
	case h.wrong == takesAnyLength:
	case h.wrong == cutsLongLease:
		length = min(length, Lease)
	case r.GetLease() != nil && !r.GetLease().IsValid() || length > Lease:
		length = 0
	}
	switch {
	case length > 0 || r.GetLease() != nil && h.wrong == takesAnyLength:
		if until := q.at.Add(length); until.After(l.until) {
			l.until = until
		}
	case q.viewer != "":
		h.viewers[q.viewer] = nil
	default:
		h.lost(q.browser, v1.Failure_FAILURE_GONE)
	}
}

// Tick ends what has run out and renews what is due.
func (h *FakeHost) Tick() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock.Now()
	if h.send != nil && !h.since.IsZero() && now.Sub(h.since) >= silence && h.wrong != staysOnSilentLink {
		h.cut()
		h.send = nil
	}
	for id, l := range h.viewers {
		switch {
		case l == nil:
		case !l.until.IsZero() && !now.Before(l.until):
			h.viewers[id] = nil
		case now.Sub(l.asked) >= renewEvery:
			h.ask(l, id)
		}
	}
	for id, l := range h.browsers {
		switch {
		case !l.until.IsZero() && !now.Before(l.until):
			h.lost(id, v1.Failure_FAILURE_GONE)
		case l.until.IsZero() && now.Sub(l.began) >= Lease && h.wrong != waitsForever:
			h.lost(id, v1.Failure_FAILURE_START)
		case now.Sub(l.asked) >= renewEvery:
			h.ask(l, "")
		}
	}
}

// Running implements Host.
func (h *FakeHost) Running(profile string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.browsers[profile]; b != nil {
		return b.session
	}
	return ""
}

// LeaseEnd implements Host.
func (h *FakeHost) LeaseEnd(profile string) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.browsers[profile]; b != nil {
		return b.until
	}
	return time.Time{}
}

// Asked implements Host.
func (h *FakeHost) Asked() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.asked)
}

// Accepts implements Host.
func (h *FakeHost) Accepts(profile, token string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return token != "" && h.tokens[profile] == token
}

// Watching implements Host.
func (h *FakeHost) Watching(viewer string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.viewers[viewer] != nil
}

// MoveFile implements Host.
func (h *FakeHost) MoveFile(profile string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for end := time.Now().Add(patience); !h.confirmed && time.Now().Before(end); h.mu.Lock() {
		h.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	h.sequence++
	e := &v1.Event{Sequence: h.sequence, Time: timestamppb.New(h.clock.Now()), ProfileId: profile,
		Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{Direction: v1.FileMoved_DIRECTION_UPLOAD, Size: 1}}}
	if b := h.browsers[profile]; b != nil {
		e.SessionId = b.session
	}
	h.events = append(h.events, e)
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{e}}}})
}

// Backup implements Host.
func (h *FakeHost) Backup() (restore func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	profiles, started, events, sequence := map[string]*hostProfile{}, maps.Clone(h.started), slices.Clone(h.events), h.sequence
	for id, p := range h.profiles {
		profiles[id] = &hostProfile{want: p.want, failure: p.failure}
	}
	return func() {
		h.mu.Lock()
		h.profiles, h.started, h.events, h.sequence = profiles, started, events, sequence
		h.mu.Unlock()
		h.Restart()
	}
}

// Restart implements Host. The connection ends with the process. If it went on, the gateway would believe its Hello from
// before the crash, and wait for answers of a host that doesn't know what it was asked.
func (h *FakeHost) Restart() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.forget()
	h.send = nil
	if h.cut != nil {
		h.cut()
	}
}
