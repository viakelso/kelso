package browsers

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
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
		if u := byName["one"].CutEverywhere(ctx, "brh_nobody"); len(u) == 0 {
			break
		}
		if time.Now().After(end) {
			w.Fatal("the gateways don't listen")
		}
	}
	return byName["one"], byName["two"]
}

func (w *world) withdraw() {
	w.Helper()
	if _, err := w.hub.WithdrawHost(w.ctx, w.wsp, w.host, w.owner.ID); err != nil {
		w.Fatal(err)
	}
}

// ended waits for the host's connection to end.
func ended(t *testing.T, st *hostStream, within time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := st.Receive(); err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("the host's connection goes on")
	}
}

// A withdrawal cuts the host's connection also on the other gateway process, which says so: nobody is unreached.
func TestACutReachesEveryGateway(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	st := w.dial(ctx, two, con)
	w.withdraw()
	if u := one.CutEverywhere(ctx, w.host); len(u) != 0 {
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
	w.withdraw()
	if u := one.CutEverywhere(ctx, w.host); !slices.Equal(u, []string{"two"}) {
		t.Errorf("unreached: %v", u)
	}
	before := w.wanted(con)
	w.clock.Advance(Lease / 4)
	renew := &v1.Renew{RequestId: 1, Idle: durationpb.New(0), Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: uint64(before.Number)}}}
	if err := talks.Send(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: renew}}); err != nil {
		t.Fatal(err)
	}
	ended(t, talks, 5*time.Second)
	if after := w.wanted(con); !after.LeaseEnd.Equal(*before.LeaseEnd) || w.row(id).State != stateReady {
		t.Errorf("the withdrawn host's renewal counted: %v, before %v", after.LeaseEnd, before.LeaseEnd)
	}

	w.exec("UPDATE browser_hosts SET status = 'active' WHERE id = '%s'", w.host)
	two.recheck = 50 * time.Millisecond
	silent := w.dial(ctx, two, con)
	w.withdraw()
	ended(t, silent, 5*time.Second)
}
