// Package browserhost has the cases that the gateway and a browser host must pass together (38 Between the gateway and
// the browser host), and a fake of each side: a real host is tested against the fake gateway, the real gateway against
// the fake host. The Link between them disturbs what they say to each other.
//
// Two fakes that agree prove nothing about the protocol. They show that the cases can be passed.
package browserhost

import (
	"net/http"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/pkg/clock"
)

// Lease is how long a browser or a viewer may go on after the host asked: the default of Settings, which the fake gateway
// doesn't send. renewEvery is how often the host asks: after a third of it.
const (
	Lease      = 2 * time.Minute
	renewEvery = Lease / 3
	// maxQuestions is how many questions about one browser can be open. The answer to an earlier one couldn't give any time.
	maxQuestions = int(Lease / renewEvery)
	// silence is how long the host stays on a connection that brings no answer to its questions.
	silence = 3 * renewEvery
)

// State is a session's state as the gateway shows it to people.
type State string

// The states of a session. Agent and Person: the host has confirmed who has control.
const (
	Waiting State = "waiting"
	Agent   State = "agent"
	Person  State = "person"
	Ending  State = "ending"
	Ended   State = "ended"
)

// Gateway is what the cases do with a gateway. It has two profiles, of one host.
type Gateway interface {
	// Profiles are the ids of the two.
	Profiles() (p, q string)
	// Address is where the host connects to.
	Address() (url string, client *http.Client)
	// Open puts an approved session in the profile's queue.
	Open(profile string) (session string)
	End(session string)
	TakeOver(session, viewer string)
	HandBack(session string)
	// Lose takes away the access behind a session or viewer, without telling anybody. The next renewal finds out.
	Lose(sessionOrViewer string)
	// Token makes a token for the session's agent.
	Token(session string) (string, error)
	// Accepts reports whether an agent with this token may use the profile's browser now.
	Accepts(profile, token string) bool
	// View lets a new viewer watch, EndView ends one.
	View(profile, viewer string) error
	EndView(viewer string)
	State(session string) State
	// Stored are the sequence numbers of the events it has written down, in that order.
	Stored() []uint64
	// Restart loses everything that isn't in the database.
	Restart()
	// Backup copies the database. The function it returns puts the copy in place of what is there then, and restarts.
	Backup() (restore func())
	// Tick is called after the clock has moved.
	Tick()
}

// Host is what the cases see of a browser host.
type Host interface {
	// Running is the session whose browser runs for a profile, or "".
	Running(profile string) string
	// LeaseEnd is when that browser stops by itself.
	LeaseEnd(profile string) time.Time
	// Asked is how many questions about leases it still keeps an answer's place for.
	Asked() int
	Watching(viewer string) bool
	// MoveFile makes an event, of the session whose browser runs. It waits until the gateway has confirmed the host's memory.
	MoveFile(profile string)
	// Restart is a crash: everything that isn't on disk is lost, browsers and the connection to the gateway too, also a
	// connection that is still being made. Then it connects again.
	Restart()
	// Backup copies the disk. The function it returns is a crash after which the copy is there instead.
	Backup() (restore func())
	Tick()
}

// Sides makes the two sides of a case.
type Sides struct {
	Gateway func(*testing.T, *clock.Fake) Gateway
	Host    func(t *testing.T, c *clock.Fake, url string, client *http.Client) Host
	// NoViewers skips what needs a viewer that watches: the gateway can't let anybody watch yet.
	NoViewers bool
}

// Fakes are both fakes.
var Fakes = Sides{
	Gateway: func(t *testing.T, c *clock.Fake) Gateway { return NewFakeGateway(t, c) },
	Host: func(t *testing.T, c *clock.Fake, url string, client *http.Client) Host {
		return NewFakeHost(t, c, url, client)
	},
}

// Rules that a fake can break, for TestWrongFakes.
const (
	trustsEqualNumber    = "gateway trusts an equal number"
	staysBehind          = "gateway stays behind the host"
	freesAfterLease      = "gateway frees a profile when the lease is over"
	runsOnAfterConflict  = "host runs on after a conflict"
	knowsOnlyLastSession = "host knows only the last session"
	needsNoAnswer        = "host gives a lease before the first answer"
	takesAnyLength       = "host takes a lease of any length"
	cutsLongLease        = "host cuts a lease that is too long"
	waitsForever         = "host waits for a first answer for ever"
	keepsQuestions       = "host keeps every question"
	staysOnSilentLink    = "host stays on a link without answers"
	keepsOldHosts        = "host goes on with other allowed hosts"
	takesLateYes         = "host starts a browser again on a late yes"
	takesEarlierAnswer   = "host takes an answer for an earlier number"
	renewsEarlierNumber  = "gateway renews an earlier number"
	takesEarlierToken    = "gateway takes a token of an earlier number"
	confirmsRefused      = "gateway confirms an event it refused"
	refusesGap           = "gateway refuses events after a gap"
	refusesLostSession   = "gateway refuses an event of a session it has lost"
	refusesLostProfile   = "gateway refuses an event of a profile it has lost"
	refusesUnknownKind   = "gateway refuses an event of a kind it doesn't know"
	takesOthersSession   = "gateway takes an event of another profile's session"
	trustsOldCopy        = "host trusts an old copy of its memory"
	startsUnconfirmed    = "host starts a browser before the gateway has confirmed its memory"
)

// Run plays every case. Replace one side of Fakes by the real one.
//
// What the cases don't show, so that each side needs tests of its own: that whoever takes over may do so and watches
// already; two openings in the same moment, because each call here ends before the next; that a browser stops at its
// deadline without the host's process; and that access is checked at all, because Lose only says that it is gone.
func Run(t *testing.T, s Sides) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.viewers && s.NoViewers {
				t.Skip("this gateway has no viewers yet")
			}
			t.Parallel()
			w := &world{T: t, clock: clock.NewFake(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))}
			w.gw = s.Gateway(t, w.clock)
			w.p, w.q = w.gw.Profiles()
			w.link = newLink(t, w.gw)
			w.host = s.Host(t, w.clock, w.link.url, w.link.client)
			c.run(w)
		})
	}
}

type world struct {
	*testing.T
	clock *clock.Fake
	gw    Gateway
	link  *link
	host  Host
	p, q  string // the profiles
	asked uint64 // by told
}

func (w *world) advance(d time.Duration) {
	w.clock.Advance(d)
	w.gw.Tick()
	w.host.Tick()
}

// patience is how long a case waits for something that has to happen.
var patience = 15 * time.Second

// until waits for something that has to happen.
func (w *world) until(what string, ok func() bool) {
	w.Helper()
	for end := time.Now().Add(patience); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			w.Fatalf("never happened: %s", what)
		}
	}
}

func (w *world) state(session string, want State) {
	w.Helper()
	w.until(session+" is "+string(want)+", not "+string(w.gw.State(session)), func() bool { return w.gw.State(session) == want })
}

// open opens a session and waits until its agent can work, under a lease.
func (w *world) open(profile string) string {
	w.Helper()
	s := w.gw.Open(profile)
	w.state(s, Agent)
	w.leased(profile)
	return s
}

// leased waits until the lease runs as long as it can at this moment.
func (w *world) leased(profile string) {
	w.Helper()
	w.until("a full lease for "+profile, func() bool { return w.host.LeaseEnd(profile).Equal(w.clock.Now().Add(Lease)) })
}

func (w *world) token(session string) string {
	w.Helper()
	tok, err := w.gw.Token(session)
	if err != nil {
		w.Fatalf("no token for %s: %v", session, err)
	}
	return tok
}

// told waits until the host has handled everything that it was sent, by its refusal of a stream that comes after it.
func (w *world) told() {
	w.Helper()
	w.asked++
	id := 1<<40 + w.asked
	w.link.toHost.forge(w, &v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: id, Kind: v1.Open_KIND_CDP, Profile: &v1.Held{ProfileId: "none"}}}})
	w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetRefused().GetStreamId() == id })
}

// heard waits until the gateway has handled everything the host said, by an event that comes after it.
func (w *world) heard() {
	w.Helper()
	n := len(w.gw.Stored())
	w.host.MoveFile(w.p)
	w.until("the event is stored", func() bool { return len(w.gw.Stored()) > n })
}
