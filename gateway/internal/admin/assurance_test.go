package admin_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

func assurance(a gen.BrokerGroupUpdateRequiredAssurance) *gen.BrokerGroupUpdateRequiredAssurance {
	return &a
}

func (w *world) newGroup(name string) string {
	w.t.Helper()
	res, err := w.admin.CreateBrokerGroup(w.as(), gen.CreateBrokerGroupRequestObject{Body: &gen.CreateBrokerGroupJSONRequestBody{Name: name}})
	if err != nil {
		w.t.Fatal(err)
	}
	return res.(gen.CreateBrokerGroup201JSONResponse).Id
}

// Policy reads a connection's broker assurance as its group's required assurance, so no broker below it may serve the
// group: a pending broker blocks raising it, a broker below it can't be approved into it, and no broker below it can
// move in.
func TestGroupAssuranceHoldsForEveryBroker(t *testing.T) {
	w := newWorld(t)
	pending := w.addBroker("pending") // assurance none, in the default group

	// The active broker of the default group has none as well; move it out so only the pending one is left.
	attestedGroup := w.newGroup("attested")
	if _, err := w.admin.MoveBroker(w.as(), gen.MoveBrokerRequestObject{Broker: string(w.broker.brk), Body: &gen.BrokerMove{Group: "attested"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "default",
		Body: &gen.BrokerGroupUpdate{RequiredAssurance: assurance(gen.BrokerGroupUpdateRequiredAssurancePlatformAttested)}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("raising above a pending broker: %v", err)
	}

	// Raise it while the broker isn't there yet (it registers after), then try to approve it.
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupUpdate(w.ctx, store.BrokerGroupUpdateParams{Name: "default", Labels: []byte(`{}`),
			RequiredAssurance: "self-reported", WorkspaceID: string(w.wsp), ID: w.group})
		return err
	})
	_, err := w.admin.ApproveBroker(w.as(), gen.ApproveBrokerRequestObject{Broker: string(pending), Body: &gen.ApproveBrokerJSONRequestBody{Sas: "apple-banana-cherry"}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("approving below the group's assurance: %v", err)
	}
	if b := w.brokerRow(string(pending)); b.Status != "pending" {
		t.Fatalf("status %s", b.Status)
	}

	// A move into a group that requires more than the broker has is refused, and nothing moves.
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "default",
		Body: &gen.BrokerGroupUpdate{RequiredAssurance: assurance(gen.BrokerGroupUpdateRequiredAssuranceNone)}}); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupUpdate(w.ctx, store.BrokerGroupUpdateParams{Name: "strict", Labels: []byte(`{}`),
			RequiredAssurance: "platform-attested", WorkspaceID: string(w.wsp), ID: attestedGroup})
		return err
	})
	if _, err := w.admin.MoveBroker(w.as(), gen.MoveBrokerRequestObject{Broker: string(pending), Body: &gen.BrokerMove{Group: "strict"}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("move into a stricter group: %v", err)
	}
	if b := w.brokerRow(string(pending)); b.GroupID != w.group {
		t.Fatal("the refused move moved the broker")
	}
}

func (w *world) brokerRow(id string) store.Broker {
	w.t.Helper()
	var b store.Broker
	w.q(func(q *store.Queries) error {
		rows, err := q.BrokerGet(w.ctx, string(w.wsp), id)
		if err == nil && len(rows) == 1 {
			b = rows[0]
		}
		return err
	})
	return b
}

// A connection created while its broker moves ends up in the broker's group either way. The move holds the broker's
// row; creation waits for it, then finds the broker gone from the group and creates nothing there.
func TestCreateDuringMoveNeverBindsTheOldGroup(t *testing.T) {
	w := newWorld(t)
	office := w.newGroup("office")
	before := w.create("before-move", gen.ShortcutReadOnly, nil)
	locked, release, moved := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		// Play MoveBroker's transaction: lock the broker, move it, hold the lock until released.
		moved <- w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			if _, err := q.BrokerGetForUpdate(w.ctx, string(w.wsp), string(w.broker.brk)); err != nil {
				return err
			}
			close(locked)
			<-release
			if err := q.BrokerMove(w.ctx, office, string(w.wsp), string(w.broker.brk)); err != nil {
				return err
			}
			_, err := q.ConnectionMoveWithBroker(w.ctx, &office, time.Now(), string(w.wsp), string(w.broker.brk))
			return err
		})
	}()
	<-locked
	created := make(chan error, 1)
	go func() {
		preset := gen.ShortcutReadOnly
		_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
			BrokerGroup: "default", Connector: "github", Label: "raced", Shortcut: &preset}})
		created <- err
	}()
	select {
	case err := <-created:
		t.Fatalf("creation didn't wait for the move: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	if err := <-created; kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("created in a group its broker left: %v", err)
	}
	// The other order: a connection created first moved with its broker.
	if got := w.get(before.Id).BrokerGroup; got != office {
		t.Fatalf("group %s, want %s", got, office)
	}
}

// A broker's report re-derives the connection's group from the broker's, so a row bound to a group its broker left
// (however it happened) is repaired at the next report.
func TestReportRebindsTheConnectionToItsBrokersGroup(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	office := w.newGroup("office")
	w.q(func(q *store.Queries) error { return q.BrokerMove(w.ctx, office, string(w.wsp), string(w.broker.brk)) })
	if w.get(c.Id).BrokerGroup == office {
		t.Fatal("setup: the connection moved already")
	}
	w.q(func(q *store.Queries) error {
		return q.ConnectionRecordDigest(context.Background(), store.ConnectionRecordDigestParams{BrokerID: string(w.broker.brk),
			RecordDigest: []byte{1}, Now: time.Now(), WorkspaceID: string(w.wsp), ID: c.Id})
	})
	if got := w.get(c.Id).BrokerGroup; got != office {
		t.Fatalf("group after the report %s, want %s", got, office)
	}
}

// A broker that didn't hold the connection (a claim of an unheld or another broker's row) takes the row's broker_id but
// never moves it into its own group, whose labels and assurance may be weaker.
func TestReportByAnotherBrokerKeepsTheGroup(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	before := w.get(c.Id).BrokerGroup
	other := w.addBroker("active")
	office := w.newGroup("office")
	w.q(func(q *store.Queries) error { return q.BrokerMove(w.ctx, office, string(w.wsp), string(other)) })
	w.q(func(q *store.Queries) error {
		return q.ConnectionRecordDigest(context.Background(), store.ConnectionRecordDigestParams{BrokerID: string(other),
			RecordDigest: []byte{1}, Now: time.Now(), WorkspaceID: string(w.wsp), ID: c.Id})
	})
	if got := w.get(c.Id).BrokerGroup; got != before {
		t.Fatalf("a claim by another broker moved the connection to %s (was %s)", got, before)
	}
}
