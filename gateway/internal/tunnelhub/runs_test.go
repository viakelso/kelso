package tunnelhub_test

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// runsSeen is a StateSink that keeps the run of each report.
type runsSeen struct {
	stateSink
	runs chan int64
}

func (s runsSeen) BrokerState(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, run int64, _ *brokerv1.StateReport) (core.RecordFollowUp, error) {
	s.runs <- run
	return core.RecordFollowUp{}, nil
}

// TestRunsAreNumbered: what a broker says of its store is ordered by its run first (a broker restored from a backup
// starts again), so reports and answers carry the run's number. A new tunnel or a gateway that started again is no new
// run.
func TestRunsAreNumbered(t *testing.T) {
	seen := runsSeen{runs: make(chan int64, 1)}
	sink := func(c *tunnelhub.Config) { c.State = seen }
	w := newWorld(t, sink)
	b, other := newBroker(t), newBroker(t)
	other.run = "x"
	w.join(b)
	w.join(other)
	for _, step := range []struct {
		name, run string
		restart   bool
		want      int64
	}{
		{"first", "a", false, 1},
		{"connected again", "a", false, 1},
		{"after the gateway started again", "a", true, 1},
		{"after the broker started again", "b", false, 2},
		{"another start", "c", false, 3},
		{"a copy that started first, connected again", "a", false, 1},
		{"the newest run after it", "c", false, 3},
		{"the first run after the gateway started again", "a", true, 1},
	} {
		if step.restart {
			w.start(sink)
		}
		w.session(other)
		b.run = step.run
		s := w.session(b)
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1}}}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-seen.runs:
			if got != step.want {
				t.Errorf("%s: a report of run %d, want %d", step.name, got, step.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no report arrived", step.name)
		}
		go func() {
			for {
				f, err := s.Receive()
				if err != nil {
					return
				}
				if e := f.GetExec(); e != nil {
					_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{
						ExecId: e.GetExecId(), Credential: &brokerv1.CredentialResult{}}}})
				}
			}
		}()
		res, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{
			ExecId: ids.New(ids.PrefixExec), Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "check"}}}})
		if err != nil || res.Run != step.want {
			t.Errorf("%s: an answer of run %d, want %d (%v)", step.name, res.Run, step.want, err)
		}
	}
}

// TestOneBrokerAtTwoGateways: a broker keeps a tunnel to each gateway, and any of them brings its news. The tunnel opened
// last goes away; what the other one reports afterwards still counts, and so does a restored broker with older revisions.
func TestOneBrokerAtTwoGateways(t *testing.T) {
	w := newWorld(t)
	sink := func(c *tunnelhub.Config) { c.State = routing.NewState(w.st.WithWorkspace, nil) }
	w.start(sink)
	second := *w
	second.srv = nil
	second.start(sink)
	b := newBroker(t)
	b.run = "a"
	w.join(b)

	con := ids.New(ids.PrefixConnection)
	record, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1,
		Config: map[string]string{}, Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	report := func(revision int64, scopes ...string) *brokerv1.BrokerFrame {
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
			Credentials: []*brokerv1.CredentialSlotState{{ConnectionId: con, Slot: "default", Kind: "oauth2", Scopes: scopes, Revision: revision}},
			Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREDENTIAL, Id: con,
				Object: record, RecordRevision: 1, Label: "github-local"}}}}}
	}
	expect := func(step string, want ...string) {
		t.Helper()
		var got []string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			w.q(func(q *store.Queries) error {
				rows, err := q.ConnectionGet(w.ctx, string(w.wsp), con)
				if err == nil && len(rows) == 1 {
					got = rows[0].CredentialScopes
				}
				return err
			})
			if slices.Equal(got, want) {
				return
			}
		}
		t.Fatalf("%s: %q, want %q", step, got, want)
	}

	older, later := w.session(b), second.session(b)
	if err := later.Send(report(10, "read", "write")); err != nil {
		t.Fatal(err)
	}
	expect("the later tunnel", "read", "write")
	_ = later.CloseRequest()
	_ = later.CloseResponse()
	if err := older.Send(report(11, "read")); err != nil {
		t.Fatal(err)
	}
	expect("a renewal with fewer scopes, on the older tunnel", "read")

	b.run = "restored"
	if err := second.session(b).Send(report(10, "read", "write")); err != nil {
		t.Fatal(err)
	}
	expect("the restored credential", "read", "write")
}

// reports passes state reports on and says when each is stored.
type reports struct {
	tunnelhub.StateSink
	stored chan int64
}

func (r reports) BrokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, s *brokerv1.StateReport) (core.RecordFollowUp, error) {
	todo, err := r.StateSink.BrokerState(ctx, wsp, brk, run, s)
	r.stored <- run
	return todo, err
}

// twoGateways is a world with a second gateway on the same database. Each report either of them has stored is told on the
// channel, by the run it came from. clocks: one for each gateway, or none for the system's.
func twoGateways(t *testing.T, clocks ...core.Clock) (first, second *world, stored chan int64) {
	t.Helper()
	first, stored = newWorld(t), make(chan int64, 16)
	sink := func(gateway int) func(c *tunnelhub.Config) {
		return func(c *tunnelhub.Config) {
			c.State = reports{routing.NewState(first.st.WithWorkspace, nil), stored}
			if len(clocks) > 0 {
				c.Clock = clocks[gateway]
			}
		}
	}
	first.start(sink(0))
	w := *first
	w.srv = nil
	w.start(sink(1))
	return first, &w, stored
}

func wait(t *testing.T, stored chan int64) int64 {
	t.Helper()
	select {
	case run := <-stored:
		return run
	case <-time.After(10 * time.Second):
		t.Fatal("no report was stored")
		return 0
	}
}

// Two processes with one broker's identity, the second one with a copy of an older store, connect in turn. Connecting
// again makes neither the newer one, so the scopes are those of the process that started last, in reports and answers.
func TestACopyOfABrokerStaysOlder(t *testing.T) {
	w, second, stored := twoGateways(t)
	b := newBroker(t)
	b.run = "a"
	w.join(b)
	other := *b
	other.run = "b"

	con := ids.New(ids.PrefixConnection)
	record, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1,
		Config: map[string]string{}, Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct {
		gateway  *world
		as       *fakeBroker
		run      int64
		revision int64
		scopes   []string
		want     []string
	}{
		{w, b, 1, 20, []string{"read", "write"}, []string{"read", "write"}},
		{second, &other, 2, 10, []string{"read"}, []string{"read"}},
		{w, b, 1, 30, []string{"read", "write"}, []string{"read"}},
		{second, &other, 2, 11, []string{"read"}, []string{"read"}},
	} {
		s := step.gateway.session(step.as)
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
			Credentials: []*brokerv1.CredentialSlotState{{ConnectionId: con, Slot: "default", Kind: "oauth2", Scopes: step.scopes, Revision: step.revision}},
			Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREDENTIAL, Id: con,
				Object: record, RecordRevision: 1, Label: "github-local"}}}}}); err != nil {
			t.Fatal(err)
		}
		if run := wait(t, stored); run != step.run {
			t.Errorf("step %d: a report of run %d, want %d", i, run, step.run)
		}
		go func() {
			for {
				f, err := s.Receive()
				if err != nil {
					return
				}
				if e := f.GetExec(); e != nil {
					_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{
						ExecId: e.GetExecId(), Credential: &brokerv1.CredentialResult{Scopes: step.scopes, Revision: step.revision + 1}}}})
				}
			}
		}()
		expect := func(what string) {
			t.Helper()
			w.q(func(q *store.Queries) error {
				rows, err := q.ConnectionGet(w.ctx, string(w.wsp), con)
				if err != nil || len(rows) != 1 || !slices.Equal(rows[0].CredentialScopes, step.want) {
					t.Errorf("step %d, after the %s: %+v, %v; want %q", i, what, rows, err, step.want)
				}
				return nil
			})
		}
		expect("report")
		res, err := step.gateway.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{
			ExecId: ids.New(ids.PrefixExec), Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "check"}}}})
		if err != nil || res.Run != step.run {
			t.Fatalf("step %d: an answer of run %d, %v; want %d", i, res.Run, err, step.run)
		}
		w.q(func(q *store.Queries) error {
			r := res.Result.GetCredential()
			return q.ConnectionSetScopes(w.ctx, store.ConnectionSetScopesParams{Scopes: r.GetScopes(), Run: res.Run, Revision: r.GetRevision(),
				Now: time.Now(), WorkspaceID: string(w.wsp), ID: con})
		})
		expect("answer")
	}
}

// A broker that starts opens its tunnels at once, one to each gateway. They are one run.
func TestARunIsNumberedOnce(t *testing.T) {
	w, second, stored := twoGateways(t)
	b := newBroker(t)
	w.join(b)
	for i := range int64(10) {
		b.run = "start-" + strconv.FormatInt(i, 10)
		for _, g := range []*world{w, second} {
			go func() {
				if err := g.session(b).Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1}}}); err != nil {
					t.Error(err)
				}
			}()
		}
		if one, two := wait(t, stored), wait(t, stored); one != i+1 || two != i+1 {
			t.Fatalf("start %d: runs %d and %d", i+1, one, two)
		}
	}
}

// The gateways remember the newest hundred runs, and an older one while it is connected. How long a run has been silent is
// the database's to say: a gateway whose clock is ahead would drop a run that reports to the other one, and one whose clock
// is behind would keep them all.
func TestOldRunsAreForgotten(t *testing.T) {
	report := &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1}}}
	heartbeat := &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{}}}
	for _, tc := range []struct {
		name          string
		prunes, other time.Duration // how far each gateway's clock is ahead
		sign          *brokerv1.BrokerFrame
	}{
		{"clocks agree, a report", 0, 0, report},
		{"clocks agree, a heartbeat", 0, 0, heartbeat},
		{"the pruning gateway ahead, a report", 2 * time.Hour, 0, report},
		{"the pruning gateway ahead, a heartbeat", 2 * time.Hour, 0, heartbeat},
		{"the pruning gateway behind, a report", 0, 2 * time.Hour, report},
		{"the pruning gateway behind, a heartbeat", 0, 2 * time.Hour, heartbeat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			one, two := fakes.NewClock(now), fakes.NewClock(now)
			w, second, stored := twoGateways(t, one, two)
			b := newBroker(t)
			w.join(b) // while the clocks agree: the certificate is valid at both
			one.Advance(tc.prunes)
			two.Advance(tc.other)
			run := func(g *world, id string) (*connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame], int64) {
				t.Helper()
				as := *b
				as.run = id
				s := g.session(&as)
				if err := s.Send(report); err != nil {
					t.Fatal(err)
				}
				return s, wait(t, stored)
			}
			run(second, "gone")
			connected, _ := run(second, "connected")
			// Two hours pass, then the connected run is heard of.
			storetest.AgeBrokerRuns(t, w.db, 2*time.Hour)
			before := storetest.BrokerRunSeenAt(t, w.db, "connected")
			if err := connected.Send(tc.sign); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(10 * time.Second); storetest.BrokerRunSeenAt(t, w.db, "connected").Equal(before); time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the run was not marked as seen")
				}
			}
			if tc.sign == report {
				wait(t, stored)
			}
			for i := range int64(100) {
				if _, n := run(w, "start-"+strconv.FormatInt(i, 10)); n != i+3 {
					t.Fatalf("start %d: run %d", i, n)
				}
			}
			if _, n := run(w, "start-0"); n != 3 {
				t.Errorf("one of the newest hundred came back as run %d", n)
			}
			if _, n := run(w, "connected"); n != 2 {
				t.Errorf("the connected run came back as run %d", n)
			}
			if _, n := run(w, "gone"); n != 103 {
				t.Errorf("a forgotten run came back as run %d", n)
			}
		})
	}
}

func TestALiveEndReportCarriesItsAuthenticatedTunnelRun(t *testing.T) {
	type ended struct {
		run int64
		id  string
	}
	seen := make(chan ended, 1)
	runs := make(chan int64, 4)
	w := newWorld(t, func(c *tunnelhub.Config) {
		c.QuestionRun = func(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, run int64) error { runs <- run; return nil }
		c.QuestionEnd = func(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, run int64, end *brokerv1.ServiceQuestionEnd) error {
			seen <- ended{run, end.GetContinuation()}
			return nil
		}
	})
	b := newBroker(t)
	w.join(b)
	for i, run := range []string{"first", "second", "first"} {
		b.run = run
		session := w.session(b)
		want := int64(1)
		if i == 1 {
			want = 2
		}
		select {
		case got := <-runs:
			if got != want {
				t.Fatal("hello changed the broker run", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("hello did not check earlier live questions")
		}
		if err := session.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{ServiceQuestionEnd: &brokerv1.ServiceQuestionEnd{Continuation: "12345678901234567890123456789012", Reason: brokerv1.ServiceQuestionEnd_STREAM_LOST}}}}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-seen:
			if got.run != want || got.id != "12345678901234567890123456789012" {
				t.Fatal("notice lost its authenticated run")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("end notice was not delivered")
		}
	}
}

// The broker run that asked is told that nobody will answer. Another run, broker or workspace has no such question. A question that
// outlives its run goes to whichever run is connected.
func TestADroppedQuestionGoesOnlyToTheRunThatAsked(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	b.run = "first"
	session := w.session(b)
	w.hub.DropServiceQuestion(w.wsp, b.id, 2, "another run's")
	w.hub.DropServiceQuestion(w.wsp, "brk_other", 1, "another broker's")
	w.hub.DropServiceQuestion("wsp_other", b.id, 1, "another workspace's")
	w.hub.DropServiceQuestion(w.wsp, b.id, 1, "asked")
	w.hub.DropServiceQuestion(w.wsp, b.id, 0, "outlives its run")
	for _, want := range []string{"asked", "outlives its run"} {
		if got := nextDrop(t, session); got != want {
			t.Fatal("the broker was told to drop", got)
		}
	}
}

func nextDrop(t *testing.T, s stream) string {
	t.Helper()
	for {
		f, err := receive(t, s, "the drop")
		if err != nil {
			t.Fatal(err)
		}
		if drop := f.GetServiceQuestionDrop(); drop != nil {
			return drop.GetContinuation()
		}
	}
}
