package notify_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// fakePending is a PendingSource the test sets.
type fakePending struct {
	mu   sync.Mutex
	list []approvals.Pending
	seen []string // roles of the last call
}

func (f *fakePending) PendingFor(_ context.Context, _ core.WorkspaceID, _ core.UserID, roles []string) ([]approvals.Pending, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = roles
	return slices.Clone(f.list), nil
}

func (f *fakePending) set(ps ...approvals.Pending) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = ps
}

// recorder is a Notifier that records what it was given.
type recorder struct {
	mu   sync.Mutex
	got  []notify.Notification
	ret  []notify.DeliveryID
	fail error
	// refuse is a kind that the receiver doesn't take, refused the ids of what it didn't.
	refuse  notify.Kind
	refused []string
	// during, when set, runs inside Notify before it returns (something that happens while a message is in flight).
	during func()
}

func (r *recorder) Channels() []string { return []string{"telegram", "ntfy", "webhook"} }

func (r *recorder) Notify(_ context.Context, n notify.Notification) (notify.DeliveryID, error) {
	if r.during != nil {
		r.during()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return "", r.fail
	}
	if n.Kind == r.refuse {
		r.refused = append(r.refused, n.ID)
		return "", &notify.Error{Code: notify.CodeNotFound}
	}
	r.got = append(r.got, n)
	return notify.DeliveryID(fmt.Sprint(len(r.got))), nil
}

func (r *recorder) Retract(_ context.Context, id notify.DeliveryID, n notify.Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ret = append(r.ret, id)
	r.got = append(r.got, n)
	return nil
}

func (r *recorder) all() []notify.Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = nil
}

type env struct {
	next  time.Time // of the last dispatch
	t     *testing.T
	ctx   context.Context
	db    *testkit.DB
	st    *store.Store
	clock *testkit.Clock
	svc   *notify.Service
	pend  *fakePending
	rec   *recorder
	audit *fakes.AuditLog
	keys  *keys.Manager
	wsp   core.WorkspaceID
	owner core.UserID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, db: db, st: st, clock: clock, pend: &fakePending{}, rec: &recorder{},
		audit: &fakes.AuditLog{}, keys: km, wsp: res.WorkspaceID, owner: res.OwnerID}
	e.svc, err = notify.New(notify.Config{Store: st, Keys: km, Pending: e.pend, Notifier: e.rec, Audit: e.audit,
		Origin: "https://kelso.example.org/", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) telegram() *notify.Destination {
	return &notify.Destination{Kind: notify.ChannelTelegram,
		Telegram: &notify.Telegram{BotToken: canary.TelegramBot("svc"), ChatID: "987654321"}}
}

func (e *env) put(up notify.Update) notify.Settings {
	e.t.Helper()
	s, _, err := e.svc.Put(e.ctx, e.wsp, e.owner, core.PrincipalID(e.owner), up)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) dispatch() int {
	e.t.Helper()
	n, next, err := e.svc.Dispatch(e.ctx, e.wsp)
	if err != nil {
		e.t.Fatal(err)
	}
	e.next = next
	return n
}

func (e *env) approval(age time.Duration) approvals.Pending {
	return approvals.Pending{ID: core.ApprovalID(ids.New(ids.PrefixApproval)), CreatedAt: e.clock.Now().Add(-age),
		Requester: core.PrincipalID(ids.New(ids.PrefixAgent)), Service: "github", Categories: []string{"write", "outward"}}
}

func ptr[T any](v T) *T { return &v }

// TestSettingsSealed: the destination is sealed in the row and never shown; the hint is all the API gets.
func TestSettingsSealed(t *testing.T) {
	e := newEnv(t)
	s := e.put(notify.Update{Dest: e.telegram()})
	if s.Kind != "telegram" || s.Hint != "Telegram chat …4321" || !s.Enabled || s.Detail != notify.DetailMinimal ||
		s.Reminder != 0 || s.FollowUp {
		t.Fatalf("settings %+v", s)
	}
	var row store.NotifySetting
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		row, err = q.NotifyGet(e.ctx, string(e.wsp), string(e.owner))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "sealed destination", row.DestEnc)
	canary.AssertAbsent(t, "hint", []byte(row.Hint))
	canary.AssertAbsent(t, "audit", []byte(fmt.Sprint(e.audit.Entries())))

	// Preferences change without a destination; the destination stays.
	s = e.put(notify.Update{Detail: ptr(notify.DetailNames), Reminder: ptr(30 * time.Minute), FollowUp: ptr(true)})
	if s.Hint != "Telegram chat …4321" || s.Detail != notify.DetailNames || s.Reminder != 30*time.Minute || !s.FollowUp {
		t.Fatalf("settings %+v", s)
	}
	for _, up := range []notify.Update{{Detail: ptr("everything")}, {Reminder: ptr(time.Minute)},
		{Dest: &notify.Destination{Kind: "telegram", Telegram: &notify.Telegram{BotToken: "x", ChatID: "1"}}}} {
		if _, _, err := e.svc.Put(e.ctx, e.wsp, e.owner, core.PrincipalID(e.owner), up); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%+v: %v", up, err)
		}
	}
	// A webhook destination gets a secret, returned once.
	_, secret, err := e.svc.Put(e.ctx, e.wsp, e.owner, core.PrincipalID(e.owner), notify.Update{Dest: &notify.Destination{
		Kind: notify.ChannelWebhook, Webhook: &notify.Webhook{URL: "https://hooks.example.org/kelso"}}})
	if err != nil || len(secret) < 40 {
		t.Fatalf("secret %q: %v", secret, err)
	}
	if err := e.svc.Delete(e.ctx, e.wsp, e.owner, core.PrincipalID(e.owner)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := e.svc.Get(e.ctx, e.wsp, e.owner); ok || err != nil {
		t.Fatalf("after delete: %v %v", ok, err)
	}
	var events []string
	for _, x := range e.audit.Entries() {
		events = append(events, x.Event)
	}
	if !slices.Contains(events, notify.EventSettingsChanged) || !slices.Contains(events, notify.EventSettingsRemoved) {
		t.Fatalf("audit %v", events)
	}
}

// TestBurstCoalesced: three requests within the coalescing window are one message, sent once the window passed;
// nothing more is sent while they wait.
func TestBurstCoalesced(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	a := e.approval(0)
	e.pend.set(a)
	if e.dispatch() != 0 {
		t.Fatal("sent inside the coalescing window")
	}
	e.clock.Advance(2 * time.Second)
	e.pend.set(a, e.approval(0), e.approval(0))
	if e.dispatch() != 0 {
		t.Fatal("sent inside the coalescing window")
	}
	e.clock.Advance(4 * time.Second)
	if e.dispatch() != 1 {
		t.Fatal("no notification after the window")
	}
	for range 5 {
		e.clock.Advance(10 * time.Second)
		if e.dispatch() != 0 {
			t.Fatal("the same requests were announced twice")
		}
	}
	got := e.rec.all()
	if len(got) != 1 || got[0].Kind != notify.KindPending || got[0].Count != 3 ||
		got[0].Link != "https://kelso.example.org/approvals" || got[0].Lines != nil {
		t.Fatalf("notifications %+v", got)
	}
	if got[0].Dest.Telegram == nil || got[0].Dest.Telegram.ChatID != "987654321" {
		t.Fatal("the destination was not opened for the send")
	}
	if !slices.Contains(e.pend.seen, "owner") {
		t.Fatalf("roles %v: the owner's roles decide eligibility", e.pend.seen)
	}
}

// TestMinIntervalAndNewRequests: a new request after a message waits for the minimum interval, then the count
// covers every waiting request.
func TestMinIntervalAndNewRequests(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	a := e.approval(time.Minute)
	e.pend.set(a)
	if e.dispatch() != 1 {
		t.Fatal("an old request is announced at once")
	}
	e.clock.Advance(10 * time.Second)
	b := e.approval(0)
	e.pend.set(a, b)
	e.clock.Advance(10 * time.Second)
	if e.dispatch() != 0 {
		t.Fatal("sent inside the minimum interval")
	}
	e.clock.Advance(41 * time.Second)
	if e.dispatch() != 1 {
		t.Fatal("not sent after the minimum interval")
	}
	if got := e.rec.all(); len(got) != 2 || got[1].Count != 2 {
		t.Fatalf("notifications %+v", got)
	}
}

// TestReminderAndFollowUp: one reminder after the reminder time; when nothing waits, the follow-up retracts the
// last message and the next request starts over.
func TestReminderAndFollowUp(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram(), Reminder: ptr(10 * time.Minute), FollowUp: ptr(true)})
	a := e.approval(time.Minute)
	e.pend.set(a)
	e.dispatch()
	e.clock.Advance(9 * time.Minute)
	if e.dispatch() != 0 {
		t.Fatal("reminded early")
	}
	e.clock.Advance(time.Minute)
	if e.dispatch() != 1 {
		t.Fatal("no reminder")
	}
	e.clock.Advance(time.Hour)
	if e.dispatch() != 0 {
		t.Fatal("more than one reminder")
	}
	e.pend.set()
	if e.dispatch() != 1 {
		t.Fatal("no follow-up")
	}
	if e.dispatch() != 0 {
		t.Fatal("two follow-ups")
	}
	got := e.rec.all()
	if len(got) != 3 || got[1].Kind != notify.KindReminder || got[2].Kind != notify.KindResolved ||
		!slices.Equal(e.rec.ret, []notify.DeliveryID{"2"}) {
		t.Fatalf("notifications %+v, retracted %v", got, e.rec.ret)
	}
	e.pend.set(e.approval(time.Minute))
	if e.dispatch() != 1 {
		t.Fatal("a new request after the follow-up is not announced")
	}
}

// TestNamesLevel: names come from kelso's records, cleaned; services and categories are codes.
func TestNamesLevel(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram(), Detail: ptr(notify.DetailNames)})
	agent := ids.New(ids.PrefixAgent)
	seed := fmt.Sprintf("-- +goose Up\nINSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) "+
		"VALUES ('%s', '%s', '%s', '%s', 'Fix bugs at evil.example', 'jkt');\n", e.wsp, agent, e.owner, e.owner)
	if err := testkit.Seed(e.ctx, e.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(seed)}}); err != nil {
		t.Fatal(err)
	}
	var ps []approvals.Pending
	for i := range 7 {
		p := e.approval(time.Minute)
		if i == 0 {
			p.Requester = core.PrincipalID(agent)
			p.Service = "GitHub <b>"
		}
		ps = append(ps, p)
	}
	e.pend.set(ps...)
	e.dispatch()
	got := e.rec.all()
	if len(got) != 1 || len(got[0].Lines) != notify.MaxLines || got[0].Others != 2 {
		t.Fatalf("notification %+v", got)
	}
	if l := got[0].Lines[0]; l.Who != "Fix bugs at evil-example" || l.Service != "" || !slices.Equal(l.Categories, []string{"write", "outward"}) {
		t.Fatalf("line %+v", l)
	}
	// A person who asked is named as a person, never as an agent.
	e.clock.Advance(time.Hour)
	p, q := e.approval(time.Minute), e.approval(time.Minute)
	p.Requester, q.Requester = core.PrincipalID(e.owner), core.PrincipalID(ids.New(ids.PrefixUser))
	e.pend.set(p, q)
	e.dispatch()
	got = e.rec.all()
	if l := got[len(got)-1].Lines; len(l) != 2 || l[0].Who != "The Owner" || l[1].Who != "a person" {
		t.Fatalf("lines %+v", l)
	}
}

// TestFailureBackoff: a failed delivery is retried after a backoff and shown as a code; nothing is marked covered.
func TestFailureBackoff(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	e.pend.set(e.approval(time.Minute))
	e.rec.fail = &notify.Error{Code: notify.CodeUnauthorized}
	if _, _, err := e.svc.Dispatch(e.ctx, e.wsp); notify.CodeOf(err) != notify.CodeUnauthorized {
		t.Fatalf("dispatch: %v", err)
	}
	s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner)
	if s.LastError != notify.CodeUnauthorized || s.Failures != 1 {
		t.Fatalf("settings %+v", s)
	}
	e.rec.fail = nil
	e.clock.Advance(time.Second)
	if e.dispatch() != 0 {
		t.Fatal("retried inside the backoff")
	}
	e.clock.Advance(5 * time.Second)
	if e.dispatch() != 1 {
		t.Fatal("not retried after the backoff")
	}
	s, _, _ = e.svc.Get(e.ctx, e.wsp, e.owner)
	if s.LastError != "" || s.Failures != 0 || s.LastOKAt == nil {
		t.Fatalf("settings %+v", s)
	}
}

// TestLease: while another instance holds a user's lease, this one sends nothing.
func TestLease(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	e.pend.set(e.approval(time.Minute))
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.NotifyLease(e.ctx, e.clock.Now().Add(30*time.Second), string(e.wsp), string(e.owner), e.clock.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.dispatch() != 0 {
		t.Fatal("sent under another instance's lease")
	}
	e.clock.Advance(31 * time.Second)
	if e.dispatch() != 1 {
		t.Fatal("an expired lease blocks")
	}
}

// TestDestinationChangedDuringDispatch: a dispatch that sent to the old destination while the user put in a new one
// does not record its outcome onto the new one, which would then never hear of the requests the old one was told
// about (nor inherit its backoff). Its lease is let go all the same.
func TestDestinationChangedDuringDispatch(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	e.pend.set(e.approval(time.Minute))
	hook := &notify.Destination{Kind: notify.ChannelWebhook, Webhook: &notify.Webhook{URL: "https://hooks.example.org/kelso"}}
	e.rec.during = func() {
		e.rec.during = nil
		e.put(notify.Update{Dest: hook})
	}
	if e.dispatch() != 1 {
		t.Fatal("nothing sent")
	}
	if got := e.rec.all(); len(got) != 1 || got[0].Dest.Telegram == nil {
		t.Fatalf("first message %+v", got)
	}
	var row store.NotifySetting
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		row, err = q.NotifyGet(e.ctx, string(e.wsp), string(e.owner))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if row.Kind != notify.ChannelWebhook || len(row.NotifiedIds) != 0 || row.Receipt != "" || row.LeaseUntil != nil {
		t.Fatalf("the old destination's dispatch was recorded onto the new one: %+v", row)
	}
	if e.dispatch() != 1 {
		t.Fatal("the new destination was not told about the waiting request")
	}
	if got := e.rec.all(); len(got) != 2 || got[1].Dest.Webhook == nil {
		t.Fatalf("second message %+v", got)
	}
}

// TestRecordAfterLostLease: a dispatch whose lease ran out and was taken by another instance records nothing and
// leaves the other's lease alone.
func TestRecordAfterLostLease(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram()})
	e.pend.set(e.approval(time.Minute))
	other := e.clock.Now().Add(time.Hour)
	e.rec.during = func() {
		e.rec.during = nil
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			// The lease ran out (a stalled send) and another instance took it.
			e.clock.Advance(31 * time.Second)
			_, err := q.NotifyLease(e.ctx, other, string(e.wsp), string(e.owner), e.clock.Now())
			return err
		}); err != nil {
			t.Error(err)
		}
	}
	if e.dispatch() != 1 {
		t.Fatal("nothing sent")
	}
	var row store.NotifySetting
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		row, err = q.NotifyGet(e.ctx, string(e.wsp), string(e.owner))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if row.LeaseUntil == nil || !row.LeaseUntil.Equal(other) || len(row.NotifiedIds) != 0 {
		t.Fatalf("the stale dispatch overwrote the other instance's: %+v", row)
	}
}

// TestTestNotification: the test sends now, with no rate limit, and reports a failure as a code.
func TestTestNotification(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.Test(e.ctx, e.wsp, e.owner); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("without settings: %v", err)
	}
	e.put(notify.Update{Dest: e.telegram(), Enabled: ptr(false)})
	if err := e.svc.Test(e.ctx, e.wsp, e.owner); err != nil {
		t.Fatal(err)
	}
	// The settings show the test; it isn't an approval notification, so last sent (the rate limit) stays.
	if s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner); s.LastTestAt == nil || !s.LastTestAt.Equal(e.clock.Now()) ||
		s.LastOKAt == nil || s.LastSentAt != nil {
		t.Fatalf("settings after the test %+v", s)
	}
	// Right away again: tests are the owner's own, never rate limited.
	e.rec.fail = &notify.Error{Code: notify.CodeNotFound}
	err := e.svc.Test(e.ctx, e.wsp, e.owner)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.UpstreamError {
		t.Fatalf("failed test: %v", err)
	}
	if got := e.rec.all(); len(got) != 1 || got[0].Kind != notify.KindTest || got[0].Count != 0 {
		t.Fatalf("notifications %+v", got)
	}
	// Turned off: no dispatch, even with requests waiting.
	e.rec.fail = nil
	e.pend.set(e.approval(time.Minute))
	if e.dispatch() != 0 {
		t.Fatal("dispatched while off")
	}
}

// TestFailingChannel: after the channel says unauthorized (or not found) twice running, kelso stops sending and
// shows the channel as failing until the owner tests it with success or gives a new destination.
func TestFailingChannel(t *testing.T) {
	for _, code := range []string{notify.CodeUnauthorized, notify.CodeNotFound} {
		t.Run(code, func(t *testing.T) {
			e := newEnv(t)
			e.put(notify.Update{Dest: e.telegram()})
			e.pend.set(e.approval(time.Minute))
			e.rec.fail = &notify.Error{Code: code}
			for i := range 2 {
				if _, _, err := e.svc.Dispatch(e.ctx, e.wsp); notify.CodeOf(err) != code {
					t.Fatalf("dispatch %d: %v", i, err)
				}
				s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner)
				if s.Failing != (i == 1) {
					t.Fatalf("after failure %d: failing %v", i+1, s.Failing)
				}
				e.clock.Advance(time.Hour)
			}
			e.rec.fail = nil
			sent := len(e.rec.all())
			e.clock.Advance(24 * time.Hour)
			if e.dispatch() != 0 || len(e.rec.all()) != sent {
				t.Fatal("sent to a failing channel")
			}
			// A test that gets through clears it, and what waits goes out.
			if err := e.svc.Test(e.ctx, e.wsp, e.owner); err != nil {
				t.Fatal(err)
			}
			if s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner); s.Failing || s.Failures != 0 || s.LastError != "" {
				t.Fatalf("after the test %+v", s)
			}
			if e.dispatch() != 1 {
				t.Fatal("nothing sent after the test")
			}
		})
	}
	t.Run("new destination", func(t *testing.T) {
		e := newEnv(t)
		e.put(notify.Update{Dest: e.telegram()})
		e.pend.set(e.approval(time.Minute))
		e.rec.fail = &notify.Error{Code: notify.CodeUnauthorized}
		for range 2 {
			_, e.next, _ = e.svc.Dispatch(e.ctx, e.wsp)
			e.clock.Advance(time.Hour)
		}
		if s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner); !s.Failing {
			t.Fatal("not failing")
		}
		e.rec.fail = nil
		if s := e.put(notify.Update{Dest: e.telegram()}); s.Failing {
			t.Fatal("a new destination still failing")
		}
		if e.dispatch() != 1 {
			t.Fatal("nothing sent to the new destination")
		}
	})
	t.Run("other errors only back off", func(t *testing.T) {
		e := newEnv(t)
		e.put(notify.Update{Dest: e.telegram()})
		e.pend.set(e.approval(time.Minute))
		e.rec.fail = &notify.Error{Code: notify.CodeUnavailable}
		for range 3 {
			_, e.next, _ = e.svc.Dispatch(e.ctx, e.wsp)
			e.clock.Advance(time.Hour)
		}
		if s, _, _ := e.svc.Get(e.ctx, e.wsp, e.owner); s.Failing || s.Failures != 3 {
			t.Fatalf("settings %+v", s)
		}
	})
}

// TestDueTimes: Dispatch says when work falls due next, so its job sleeps until then: the end of a
// coalescing window, a reminder, a retry; nothing when nothing waits.
func TestDueTimes(t *testing.T) {
	e := newEnv(t)
	e.put(notify.Update{Dest: e.telegram(), Reminder: ptr(10 * time.Minute)})
	if e.dispatch(); !e.next.IsZero() {
		t.Fatalf("due %v with nothing waiting", e.next)
	}
	a := e.approval(0)
	e.pend.set(a)
	if e.dispatch(); !e.next.Equal(a.CreatedAt.Add(notify.DefaultCoalesce)) {
		t.Fatalf("due %v, want the end of the coalescing window", e.next)
	}
	e.clock.Advance(notify.DefaultCoalesce)
	if e.dispatch() != 1 || !e.next.Equal(e.clock.Now().Add(10*time.Minute)) {
		t.Fatalf("due %v, want the reminder", e.next)
	}
	e.clock.Advance(10 * time.Minute)
	e.rec.fail = &notify.Error{Code: notify.CodeUnavailable}
	_, e.next, _ = e.svc.Dispatch(e.ctx, e.wsp)
	if !e.next.Equal(e.clock.Now().Add(5 * time.Second)) {
		t.Fatalf("due %v, want the retry after the first backoff", e.next)
	}
}

// TestStagedDestination: the API's way in. Stage seals the destination, inert; a Put naming its id puts it in use,
// once, for the same user, within StagedTTL. The staged row holds no secret in the clear.
func TestStagedDestination(t *testing.T) {
	e := newEnv(t)
	sg, err := e.svc.Stage(e.ctx, e.wsp, e.owner, *e.telegram())
	if err != nil {
		t.Fatal(err)
	}
	if ids.Check(ids.PrefixNotifyDest, sg.ID) != nil || sg.Kind != "telegram" || sg.Hint != "Telegram chat …4321" ||
		sg.WebhookSecret != "" || !sg.ExpiresAt.Equal(e.clock.Now().Add(notify.StagedTTL)) {
		t.Fatalf("staged %+v", sg)
	}
	var row store.NotifyStaged
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		row, err = q.NotifyStagedGet(e.ctx, string(e.wsp), string(e.owner), sg.ID, e.clock.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "staged destination", row.DestEnc)
	// Staging changes nothing the user has.
	if _, ok, _ := e.svc.Get(e.ctx, e.wsp, e.owner); ok {
		t.Fatal("staging created settings")
	}
	if k, h, ok, err := e.svc.StagedHint(e.ctx, e.wsp, e.owner, sg.ID); !ok || err != nil || k != "telegram" || h != sg.Hint {
		t.Fatalf("hint %q %q %v %v", k, h, ok, err)
	}
	if _, _, ok, _ := e.svc.StagedHint(e.ctx, e.wsp, core.UserID(ids.New(ids.PrefixUser)), sg.ID); ok {
		t.Fatal("another user sees the staged destination")
	}
	// Another user can't put it in use by naming its id (and doing so doesn't use it up).
	if _, _, err := e.svc.Put(e.ctx, e.wsp, core.UserID(ids.New(ids.PrefixUser)), core.PrincipalID(e.owner),
		notify.Update{Staged: sg.ID}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("another user's put: %v", err)
	}
	s := e.put(notify.Update{Staged: sg.ID})
	if s.Kind != "telegram" || s.Hint != sg.Hint {
		t.Fatalf("settings %+v", s)
	}
	e.pend.set(e.approval(time.Minute))
	e.clock.Advance(notify.DefaultCoalesce)
	e.dispatch()
	if got := e.rec.all(); len(got) != 1 || got[0].Dest.Telegram == nil || got[0].Dest.Telegram.BotToken != canary.TelegramBot("svc") {
		t.Fatalf("sent %+v", got)
	}
	// Used once; a used, malformed or expired id is invalid_input.
	sg2, err := e.svc.Stage(e.ctx, e.wsp, e.owner, notify.Destination{Kind: notify.ChannelWebhook,
		Webhook: &notify.Webhook{URL: "https://hooks.example.org/kelso"}})
	if err != nil || len(sg2.WebhookSecret) < 40 {
		t.Fatalf("webhook staged %+v: %v", sg2, err)
	}
	e.clock.Advance(notify.StagedTTL)
	for _, id := range []string{sg.ID, "nds_nope", sg2.ID} {
		if _, _, err := e.svc.Put(e.ctx, e.wsp, e.owner, core.PrincipalID(e.owner), notify.Update{Staged: id}); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%s: %v", id, err)
		}
	}
	if _, err := e.svc.Stage(e.ctx, e.wsp, e.owner, notify.Destination{Kind: "telegram",
		Telegram: &notify.Telegram{BotToken: "x", ChatID: "1"}}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("bad stage: %v", err)
	}
}

// KeepFailing (gateway/internal/keeper): a renewal kelso can't make is told to the user at once, on their destination,
// when notifications are on; without settings, or with them off, nothing is sent and nothing fails. The text names the
// connection, the item and the failure's code, never content, and the link is the gateway's.
func TestKeepFailing(t *testing.T) {
	e := newEnv(t)
	n := core.KeepNotice{Connection: "con_slackwork", Op: "slack.draft.renew", Item: "Q0KELSO0001",
		Since: e.clock.Now().Add(-time.Hour), Code: "upstream_error", Attempts: 3}
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, n); err != nil || len(e.rec.all()) != 0 {
		t.Fatalf("without settings: %v %v", err, e.rec.all())
	}
	e.put(notify.Update{Dest: e.telegram(), Enabled: ptr(false)})
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, n); err != nil || len(e.rec.all()) != 0 {
		t.Fatalf("turned off: %v %v", err, e.rec.all())
	}
	e.put(notify.Update{Enabled: ptr(true)})
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, n); err != nil {
		t.Fatal(err)
	}
	got := e.rec.all()
	if len(got) != 1 || got[0].Kind != notify.KindKeepFailing || got[0].Keep == nil || !reflect.DeepEqual(*got[0].Keep, n) ||
		got[0].Dest.Telegram == nil {
		t.Fatalf("notifications %+v", got)
	}
	text := got[0].Text()
	for _, want := range []string{"Q0KELSO0001", "con_slackwork", "slack.draft.renew", "upstream_error", "3",
		"https://kelso.example.org"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
	// Approval notifications aren't touched: nothing waits, nothing is dispatched.
	if e.dispatch() != 0 {
		t.Fatal("a keep notice counted as an approval notification")
	}
	// Released: kelso stopped keeping it (rescheduled sooner in the service); fixed text, no service text.
	rel := core.KeepNotice{Connection: "con_slackwork", Op: "slack.draft.renew", Item: "Q0KELSO0002",
		Since: e.clock.Now(), Released: true}
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, rel); err != nil {
		t.Fatal(err)
	}
	got = e.rec.all()
	if len(got) != 2 || got[1].Kind != notify.KindKeepReleased || !strings.Contains(got[1].Text(), "Q0KELSO0002") ||
		!strings.Contains(got[1].Text(), "no longer keeps") {
		t.Fatalf("released %+v", got)
	}
	// The connection may not be used for it any more: deleted, or still to be deleted, with the time it posts.
	gone := core.KeepNotice{Connection: "con_slackwork", Op: "slack.draft.renew", Item: "Q0KELSO0002", Since: e.clock.Now(),
		Withdrawn: true, Ended: true}
	stuck := core.KeepNotice{Connection: "con_slackwork", Op: "slack.draft.renew", Since: e.clock.Now(), Withdrawn: true,
		Code: "upstream_error", Attempts: 2, ActsAt: time.Date(2027, 1, 2, 15, 4, 5, 0, time.UTC)}
	for _, c := range []struct {
		n    core.KeepNotice
		kind notify.Kind
		want []string
	}{{gone, notify.KindKeepEnded, []string{"Q0KELSO0002", "con_slackwork", "deleted it", "Nothing was posted"}},
		{stuck, notify.KindKeepFailing, []string{"a draft whose id kelso never learned", "2 times", "upstream_error", "2027-01-02T15:04:05Z", "Delete it there"}}} {
		e.rec.reset()
		if err := e.svc.Keep(e.ctx, e.wsp, e.owner, c.n); err != nil {
			t.Fatal(err)
		}
		got := e.rec.all()
		if len(got) != 1 || got[0].Kind != c.kind {
			t.Fatalf("%s: %+v", c.kind, got)
		}
		for _, want := range c.want {
			if !strings.Contains(got[0].Text(), want) {
				t.Errorf("text %q lacks %q", got[0].Text(), want)
			}
		}
	}
	e.rec.reset()
	// Left at the service when a connection ended: each named with the time it posts, and a long list cut with its count.
	at := time.Date(2027, 1, 2, 15, 4, 5, 0, time.UTC)
	left := core.KeepNotice{Connection: "con_slackwork", Left: []core.KeptLeft{
		{Connection: "con_slackwork", Item: "Q0KELSO0003", Channel: "C0KELSO0001", ActsAt: at, Code: "credential_refused"}, {Code: core.KeptUnsure}}}
	for range 10 {
		left.Left = append(left.Left, core.KeptLeft{Item: "Q0KELSOMORE", ActsAt: at, Code: "timeout"})
	}
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, left); err != nil {
		t.Fatal(err)
	}
	got = e.rec.all()
	if len(got) != 1 || got[0].Kind != notify.KindKeepLeft {
		t.Fatalf("left %+v", got)
	}
	text = got[0].Text()
	for _, want := range []string{"con_slackwork", "could not delete 12 of its drafts", "delete it there",
		"• Q0KELSO0003 in C0KELSO0001, posts at 2027-01-02T15:04:05Z (credential_refused)",
		"• a draft whose id kelso never learned, posts at a time kelso doesn't know (unsure)", "• and 2 more"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
	e.rec.fail = &notify.Error{Code: notify.CodeNotFound}
	if err := e.svc.Keep(e.ctx, e.wsp, e.owner, n); err == nil {
		t.Fatal("a failed delivery is no error")
	}
}
