package browsers

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// twoGateways are this world's gateway process "one" and another one, "two", on the same database, both seen alive. A
// process listens for cuts only if it is told to.
func (w *world) twoGateways(ctx context.Context, listening ...string) (one, two *Service) {
	w.Helper()
	w.exec(`INSERT INTO gateway_instances (workspace_id, instance, release, file_protocol, started_at, seen_at)
		VALUES ('%[1]s', 'one', 'test', 1, now(), now()), ('%[1]s', 'two', 'test', 1, now(), now())`, w.wsp)
	w.cfg.Instances = func(ctx context.Context, q *store.Queries) ([]string, error) {
		return q.GatewayInstancesSeen(ctx, string(w.wsp), time.Now().Add(-time.Hour))
	}
	byName := map[string]*Service{}
	for _, name := range []string{"one", "two"} {
		cfg := w.cfg
		cfg.Instance = name
		s, err := New(cfg)
		if err != nil {
			w.Fatal(err)
		}
		byName[name] = s
		if slices.Contains(listening, name) {
			go func() { _ = w.st.Listen(ctx, CutChannel, s.Heard) }()
		}
	}
	// LISTEN says nothing when it is ready: a cut of no host is answered once both listen.
	for end := time.Now().Add(10 * time.Second); len(listening) == 2; {
		if u := byName["one"].CutEverywhere(ctx, "brh_nobody", 1); len(u) == 0 {
			break
		}
		if time.Now().After(end) {
			w.Fatal("the gateways don't listen")
		}
	}
	return byName["one"], byName["two"]
}

// withdraw withdraws the host, and returns the number below which its connections end.
func (w *world) withdraw() int64 {
	w.Helper()
	row, err := w.hub.WithdrawHost(w.ctx, w.wsp, w.host, w.owner.ID)
	if err != nil {
		w.Fatal(err)
	}
	return row.Connection
}

// pause pauses or resumes the host, and returns the number of its connection then.
func (w *world) pause(pause bool) int64 {
	w.Helper()
	row, err := w.hub.PauseHost(w.ctx, w.wsp, w.host, pause, w.owner.ID)
	if err != nil {
		w.Fatal(err)
	}
	return row.Connection
}

// endOf is closed when the host's connection ends. It reads the stream from then on.
func endOf(st *hostStream) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := st.Receive(); err != nil {
				return
			}
		}
	}()
	return done
}

// ended waits for the host's connection to end.
func ended(t *testing.T, end <-chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-end:
	case <-time.After(within):
		t.Fatal("the host's connection goes on")
	}
}

// alive checks that the host's connection goes on for a while.
func alive(t *testing.T, end <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-end:
		t.Fatal("the host's connection has ended")
	case <-time.After(d):
	}
}

// A withdrawal cuts the host's connection also on the other gateway process, which says so: nobody is unreached.
func TestACutReachesEveryGateway(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	st := endOf(w.dial(ctx, two, con))
	if u := one.CutEverywhere(ctx, w.host, w.withdraw()); len(u) != 0 {
		t.Errorf("unreached: %v", u)
	}
	ended(t, st, time.Second)
}

// A process that doesn't hear the cut is named. From the record on, what the host's connection there says counts for
// nothing and ends it, and a connection that says nothing ends at that process's next check.
func TestAGatewayThatMissesTheCut(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one")
	talks := w.dial(ctx, two, con)
	if u := one.CutEverywhere(ctx, w.host, w.withdraw()); !slices.Equal(u, []string{"two"}) {
		t.Errorf("unreached: %v", u)
	}
	before := w.wanted(con)
	w.clock.Advance(Lease / 4)
	renew := &v1.Renew{RequestId: 1, Idle: durationpb.New(0), Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: uint64(before.Number)}}}
	if err := talks.Send(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: renew}}); err != nil {
		t.Fatal(err)
	}
	ended(t, endOf(talks), 5*time.Second)
	if after := w.wanted(con); !after.LeaseEnd.Equal(*before.LeaseEnd) || w.row(id).State != stateReady {
		t.Errorf("the withdrawn host's renewal counted: %v, before %v", after.LeaseEnd, before.LeaseEnd)
	}

	w.exec("UPDATE browser_hosts SET status = 'active' WHERE id = '%s'", w.host)
	three, err := New(w.cfg) // listens to no cut either
	if err != nil {
		t.Fatal(err)
	}
	three.recheck = 50 * time.Millisecond
	silent := endOf(w.dial(ctx, three, con))
	w.withdraw()
	ended(t, silent, 5*time.Second)
}

// A connection that was let in just before a pause or a withdrawal, and says its Hello after it, gets no number: it is
// refused, and nothing it says counts.
func TestAConnectionLetInJustBeforeAPause(t *testing.T) {
	for name, change := range map[string]func(w *world) int64{
		"pause":    func(w *world) int64 { return w.pause(true) },
		"withdraw": func(w *world) int64 { return w.withdraw() },
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
			defer cancel()
			s := w.s()
			var below int64
			s.afterLook = func() {
				below = change(w)
				s.CutEverywhere(ctx, w.host, below)
			}
			url, client := w.serveOne(s)
			st := browserhostv1connect.NewLinkClient(client, url).Connect(ctx)
			p := w.wanted(con)
			hello := &v1.Hello{Profiles: []*v1.ProfileState{{ProfileId: con, Number: uint64(p.Number), SessionId: deref(p.SessionID)}}}
			if err := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: hello}}); err != nil {
				t.Fatal(err)
			}
			f, err := st.Receive()
			if connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("after the Hello: %v, %v", f, err)
			}
			if got := w.hostRow().Connection; got != below {
				t.Errorf("the connection got the number %d, after %d", got, below)
			}
		})
	}
}

// A process that missed a pause and the resume after it ends the connection of before at its next look: the host is
// active again, but the number of its connection isn't that connection's any more.
func TestAMissedPauseAndResume(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	_, two := w.twoGateways(ctx, "one")
	two.recheck = 300 * time.Millisecond
	end := endOf(w.dial(ctx, two, con))
	w.pause(true) // and its cut is missed
	w.pause(false)
	ended(t, end, 5*time.Second)
}

// When the database can't be reached, a connection ends once no look within confirmWithin confirmed it, even if a look
// hangs. A shorter outage ends nothing.
func TestTheDatabaseAway(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	var away atomic.Bool
	cfg := w.cfg
	cfg.Tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		if away.Load() {
			<-ctx.Done()
			return ctx.Err()
		}
		return w.cfg.Tx(ctx, wsp, fn)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.recheck, s.lookLimit, s.confirmWithin = 20*time.Millisecond, 50*time.Millisecond, time.Second
	end := endOf(w.dial(ctx, s, con))
	away.Store(true)
	time.Sleep(300 * time.Millisecond)
	away.Store(false)
	alive(t, end, 1500*time.Millisecond)
	away.Store(true)
	ended(t, end, 5*time.Second)
}

// A listener that is back after it was away may have missed a cut: every connection looks again at once.
func TestTheListenerBackLooksAgain(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	s := w.s()
	s.recheck = time.Hour
	end := endOf(w.dial(ctx, s, con))
	w.exec("UPDATE browser_hosts SET status = 'removed', connection = connection + 1 WHERE id = '%s'", w.host)
	s.Heard("")
	ended(t, end, 2*time.Second)
}

// A cut that comes late spares a connection that came after a resume: it ends only connections below its number.
func TestALateCutSparesANewConnection(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	s := w.s()
	old := endOf(w.dial(ctx, s, con))
	below := w.pause(true)
	w.pause(false)
	fresh := endOf(w.dial(ctx, s, con))
	ended(t, old, 2*time.Second)
	s.Heard(fmt.Sprintf("cut %s %s late %d", w.wsp, w.host, below))
	alive(t, fresh, 300*time.Millisecond)
	s.Heard(fmt.Sprintf("cut %s %s later %d", w.wsp, w.host, below+2))
	ended(t, fresh, 2*time.Second)
}

func (w *world) hostRow() (row store.BrowserHost) {
	w.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		rows, err := q.BrowserHostGet(w.ctx, string(w.wsp), w.host)
		if len(rows) == 1 {
			row = rows[0]
		}
		return err
	}); err != nil {
		w.Fatal(err)
	}
	return row
}
