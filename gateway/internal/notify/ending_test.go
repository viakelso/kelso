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
	mu   sync.Mutex
	user core.UserID
	ends []core.NearEnd
	fail error
}

func (n *nearEnds) NearEnds(_ context.Context, _ core.WorkspaceID, u core.UserID) ([]core.NearEnd, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if u != n.user {
		return nil, nil
	}
	return append([]core.NearEnd(nil), n.ends...), n.fail
}

func (n *nearEnds) ToldEnds(_ context.Context, _ core.WorkspaceID, ends []core.NearEnd) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, e := range ends {
		for i := range n.ends {
			if n.ends[i].Family == e.Family {
				n.ends[i].Told = true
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
// are stays out of a message that others may read, unless the person chose names. One message names all, and each end is told once.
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
	}
	if e.dispatch() != 1 {
		t.Fatal("nothing for further ends")
	}
	got = e.rec.all()[1]
	if got.Count != 7 || len(got.Lines) != notify.MaxLines || got.Others != 2 ||
		!strings.Contains(got.Text(), "• quarterly report: 15 December 2026, 10:30 UTC\n• evil-example: ") {
		t.Fatalf("with names: %q", got.Text())
	}
}

// Such a message doesn't delay one about approvals, nor replace it. One that couldn't be delivered counts as not told and is
// sent again; one whose list can't be read holds no approval back.
func TestAnEndLeavesApprovalsAlone(t *testing.T) {
	e, n := newEndsEnv(t)
	e.put(notify.Update{Dest: e.telegram(), FollowUp: ptr(true)})
	n.add("worker", time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	e.rec.fail = &notify.Error{Code: notify.CodeUnavailable}
	if _, _, err := e.svc.Dispatch(e.ctx, e.wsp); notify.CodeOf(err) != notify.CodeUnavailable {
		t.Fatalf("dispatch: %v", err)
	}
	e.rec.fail = nil
	e.clock.Advance(time.Minute)
	if e.dispatch() != 1 {
		t.Fatal("an end that wasn't delivered isn't sent again")
	}
	e.pend.set(e.approval(time.Minute))
	if e.dispatch() != 1 {
		t.Fatal("the approval waits for the message about an end")
	}
	n.add("other", time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	if e.dispatch() != 1 {
		t.Fatal("nothing for another end")
	}
	e.pend.set()
	if e.dispatch() != 1 || len(e.rec.ret) != 1 || e.rec.ret[0] != "2" {
		t.Fatalf("the follow-up edits message %v, not that of the approval", e.rec.ret)
	}
	n.fail = errors.New("no database")
	e.clock.Advance(time.Hour)
	e.pend.set(e.approval(time.Minute))
	if sent, _, err := e.svc.Dispatch(e.ctx, e.wsp); sent != 1 || err == nil {
		t.Fatalf("sent %d, %v", sent, err)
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
