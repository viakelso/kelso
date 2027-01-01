package notify_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/notify"
)

// nearEnds are the accesses of one person that end soon.
type nearEnds struct {
	mu         sync.Mutex
	user       core.UserID
	ends       []core.NearEnd
	fail       error
	unrecorded error
}

func (n *nearEnds) NearEnds(_ context.Context, _ core.WorkspaceID, u core.UserID) ([]core.NearEnd, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if u != n.user {
		return nil, nil
	}
	return append([]core.NearEnd(nil), n.ends...), n.fail
}

func (n *nearEnds) ToldEnds(_ context.Context, _ core.WorkspaceID, _ core.UserID, ends []core.NearEnd) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.unrecorded != nil {
		return n.unrecorded
	}
	for _, e := range ends {
		for i := range n.ends {
			if n.ends[i].Family == e.Family {
				n.ends[i].Told = true
				n.ends[i].Notice++
			}
		}
	}
	return nil
}

func (n *nearEnds) add(name string, at time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ends = append(n.ends, core.NearEnd{Family: core.FamilyID(ids.New(ids.PrefixFamily)),
		EndingAccess: core.EndingAccess{Holder: ids.New(ids.PrefixAgent), Name: name, End: core.AccessEnd{At: &at, Soon: true}}})
}

func newEndsEnv(t *testing.T) (*env, *nearEnds) {
	e := newEnv(t)
	n := &nearEnds{user: e.owner}
	e.useAccesses(n)
	return e, n
}

// A person with a channel is told before accesses of theirs end: how many, when the first does, and where to keep them. Who they
// are stays out of a message that others may read, unless the person chose names. One message a day names all; only an end that
// comes before the next one is told at once.
func TestAPersonIsToldBeforeAccessesEnd(t *testing.T) {
	e, n := newEndsEnv(t)
	at := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	n.add("quarterly report", at)
	if e.dispatch() != 0 {
		t.Fatal("sent without a channel")
	}
	e.put(notify.Update{Dest: e.telegram()})
	n.add("evil.example", at.Add(time.Hour))
	if e.dispatch() != 1 || e.dispatch() != 0 {
		t.Fatalf("not one message: %+v", e.rec.all())
	}
	got := e.rec.all()[0]
	if got.Kind != notify.KindEnding || got.Count != 2 || got.Lines != nil {
		t.Fatalf("notification %+v", got)
	}
	want := "kelso: 2 of your agents, apps or devices stop working soon\nThe first stops on 15 December 2026, 10:30 UTC. " +
		"Open kelso to see which, and to keep what you still need.\nhttps://kelso.example.org/"
	if text := got.Text(); text != want {
		t.Errorf("text %q", text)
	}
	e.put(notify.Update{Detail: ptr(notify.DetailNames)})
	for range notify.MaxLines {
		n.add("helper", at.Add(2*time.Hour))
		e.clock.Advance(time.Hour)
		if e.dispatch() != 0 {
			t.Fatal("a second message on one day")
		}
	}
	if next := e.clock.Now().Add(19 * time.Hour); !e.next.Equal(next) {
		t.Fatalf("comes back at %v, want %v", e.next, next)
	}
	e.clock.Advance(19 * time.Hour)
	if e.dispatch() != 1 {
		t.Fatal("nothing for further ends")
	}
	got = e.rec.all()[1]
	if got.Count != 7 || len(got.Lines) != notify.MaxLines || got.Others != 2 ||
		!strings.Contains(got.Text(), "• quarterly report: 15 December 2026, 10:30 UTC\n• evil-example: ") {
		t.Fatalf("with names: %q", got.Text())
	}
	n.add("tomorrow", e.clock.Now().Add(20*time.Hour))
	if e.dispatch() != 1 || e.dispatch() != 0 {
		t.Fatal("an end before the next message isn't told")
	}
}

// Under a limit of the workspace one use isn't enough for an agent that works once a month, so the message says the limit.
func TestTheMessageSaysTheWorkspacesLimit(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	n.add("monthly", time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	n.ends[0].End.LimitedBy, n.ends[0].End.UnlessUsed, n.ends[0].End.IdleLimit = core.LimitedByWorkspace, true, 10*24*time.Hour
	if e.dispatch() != 1 {
		t.Fatal("not told")
	}
	if text := e.rec.all()[0].Text(); !strings.Contains(text, "Your workspace ends an access after 10 days without use.") {
		t.Errorf("text %q", text)
	}
	// A stricter limit with the same end is another message: a receiver that knows the first one's id would drop it.
	n.ends[0].Told, n.ends[0].End.IdleLimit = false, 2*24*time.Hour
	e.clock.Advance(24 * time.Hour)
	if e.dispatch() != 1 {
		t.Fatal("the other limit isn't told")
	}
	if a, b := e.rec.all()[0], e.rec.all()[1]; a.ID == b.ID || !strings.Contains(b.Text(), "after 2 days without use.") {
		t.Errorf("%s and %s: %q", a.ID, b.ID, b.Text())
	}
}

// 10 days, 12 and 10 again: the third message says what the first did, but the person was told otherwise in between. A receiver that
// drops an id it knows has to take it. A message whose delivery wasn't recorded keeps its id.
func TestALimitThatComesBackIsAnotherMessage(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	n.add("monthly", time.Date(2026, 12, 25, 10, 30, 0, 0, time.UTC))
	seen := map[string]bool{}
	for i, days := range []time.Duration{10, 12, 10} {
		n.ends[0].Told = false
		n.ends[0].End.LimitedBy, n.ends[0].End.UnlessUsed, n.ends[0].End.IdleLimit = core.LimitedByWorkspace, true, days*24*time.Hour
		n.unrecorded = errors.New("no database")
		for range 2 {
			e.clock.Advance(24 * time.Hour)
			if e.dispatch() != 1 {
				t.Fatalf("message %d isn't sent", i)
			}
			n.unrecorded = nil
		}
		got := e.rec.all()
		a, b := got[len(got)-2], got[len(got)-1]
		if a.ID != b.ID || seen[b.ID] {
			t.Errorf("message %d: ids %s and %s, known %v", i, a.ID, b.ID, seen)
		}
		seen[b.ID] = true
	}
}

// What happens to such a message is nothing to those about approvals: while it waits for its next try, and at a receiver that
// refuses only this one for good, an approval is told as ever, the round doesn't fail, and the settings show no failure.
func TestAnEndLeavesApprovalsAlone(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram(), FollowUp: ptr(true)})
	n.add("worker", time.Date(2026, 12, 25, 10, 30, 0, 0, time.UTC))
	e.rec.refuse = notify.KindEnding
	refused := func() int { e.rec.mu.Lock(); defer e.rec.mu.Unlock(); return len(e.rec.refused) }
	for i := range 6 {
		if e.dispatch() != 0 || refused() != i+1 {
			t.Fatalf("try %d: refused %d times", i, refused())
		}
		e.pend.set(e.approval(time.Minute))
		if e.dispatch() != 1 || refused() != i+1 {
			t.Fatalf("after %d refusals the approval isn't told, or the message about an end didn't wait", i+1)
		}
		e.pend.set()
		if e.dispatch() != 1 {
			t.Fatal("no follow-up")
		}
		e.clock.Advance(time.Hour)
	}
	if s, _, err := e.svc.Get(e.ctx, e.wsp, e.owner); err != nil || s.Failing || s.LastError != "" {
		t.Fatalf("settings %+v %v", s, err)
	}
	for _, id := range e.rec.refused {
		if id == "" || id != e.rec.refused[0] {
			t.Fatalf("one message under several ids: %v", e.rec.refused)
		}
	}
	e.rec.refuse = ""
	if e.dispatch() != 1 {
		t.Fatal("not sent once it is taken")
	}
	n.fail = errors.New("no database")
	e.pend.set(e.approval(time.Minute))
	if e.dispatch() != 1 {
		t.Fatal("the approval waits for the list of ends")
	}
}

// It is told at least once: delivered but not recorded, it comes again under the same id, by which a receiver knows it.
func TestAnEndIsToldAgainWhenItWasntRecorded(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	n.add("worker", time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	n.unrecorded = errors.New("no database")
	if e.dispatch() != 1 {
		t.Fatal("not sent")
	}
	n.unrecorded = nil
	e.clock.Advance(24 * time.Hour)
	if e.dispatch() != 1 {
		t.Fatal("not sent again")
	}
	if got := e.rec.all(); got[0].ID == "" || got[0].ID != got[1].ID {
		t.Fatalf("ids %q and %q", got[0].ID, got[1].ID)
	}
	n.add("other", time.Date(2026, 12, 16, 10, 30, 0, 0, time.UTC))
	e.clock.Advance(24 * time.Hour)
	if got := e.rec.all(); e.dispatch() != 1 || e.rec.all()[2].ID == got[0].ID {
		t.Fatal("another message has the same id")
	}
}

func (e *env) useAccesses(a notify.Accesses) {
	e.t.Helper()
	svc, err := notify.New(notify.Config{Store: e.st, Keys: e.keys, Pending: e.pend, Accesses: a, Notifier: e.rec,
		Audit: e.audit, Origin: "https://kelso.example.org/", Clock: e.clock})
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = svc
}

// An agent of the workspace isn't the reader's own: others look after it too, and the message says so.
func TestAMessageSaysWhatIsTheWorkspaces(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram(), Detail: ptr(notify.DetailNames)})
	n.add("nightly", time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	n.ends[0].OfWorkspace = true
	if e.dispatch() != 1 {
		t.Fatal("nothing sent")
	}
	if text := e.rec.all()[0].Text(); !strings.HasPrefix(text, "kelso: 1 agent of the workspace stops working soon\n") ||
		!strings.Contains(text, "• nightly (agent of the workspace): 15 December") {
		t.Errorf("text %q", text)
	}
}
