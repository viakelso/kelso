package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/eventref"
	kevents "viakelso.com/kelso/sdk/go/events"
)

// The SDK's consumer (sdk/go/events) against the real subscription handlers over the real queue on Postgres: what
// sdk/go/events/eventstest fakes, checked once against the gateway itself.

type allowAll struct{}

func (allowAll) Deliverable(context.Context, core.Principal, core.SubscriptionID, core.SourceID) (events.Verdict, error) {
	return events.Allow, nil
}

// bearer adds a bearer token to every request.
type bearer struct {
	tok string
	rt  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return b.rt.RoundTrip(r)
}

type queueWorld struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	q    *events.Queue
	wsp  core.WorkspaceID
	p    core.Principal
	srv  *httptest.Server
	hc   *http.Client
	api  *world
	src  core.SourceID
	next int
}

func newQueueWorld(t *testing.T) *queueWorld {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	kw := fakes.NewKeyWrapper()
	km := keys.New(st, kw)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &queueWorld{t: t, ctx: ctx, st: st, wsp: res.WorkspaceID, src: core.SourceID(ids.New(ids.PrefixSource))}
	own := core.PrincipalID(res.OwnerID)
	fam := core.FamilyID(ids.New(ids.PrefixFamily))
	w.p = core.Principal{Workspace: w.wsp, ID: own, Kind: ids.KindUser, Level: core.LevelStandard,
		Scopes: []string{core.ScopeEventsRead}, Chain: core.Chain{IDs: []core.PrincipalID{own}}, ClientID: "app_x_client",
		App: "app_x", Family: fam, Session: core.SessionID(ids.New(ids.PrefixSession))}
	f := string(fam)
	if err := st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		_, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(w.wsp), ID: string(w.p.Session),
			RootPrincipalID: string(own), CreatorFamilyID: &f, Taint: string(core.TaintNone), ConfMax: "public",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.q, err = events.NewQueue(events.QueueConfig{Store: st, Keys: km, Wrapper: kw, Audit: &fakes.AuditLog{},
		Delivery: allowAll{}, Taints: &fakes.Taints{}, Apps: &fakes.Apps{}, Recheck: time.Second,
		Access: func(_ context.Context, p core.Principal) (core.Principal, error) { return p, nil },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = w.q.Run(rctx) }()
	t.Cleanup(func() { cancel(); <-done })

	idem, err := idempotency.New(st.WithWorkspace, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	api := newWorld(t, func(c *httpapi.Config) { c.Workspace, c.Subscriptions, c.Idempotency = w.wsp, w.q, idem })
	w.api = api
	w.srv = httptest.NewServer(api.h)
	t.Cleanup(w.srv.Close)
	w.hc = &http.Client{Transport: bearer{tok: api.token(w.p), rt: w.srv.Client().Transport}}
	return w
}

func (w *queueWorld) subscription() core.SubscriptionID {
	w.t.Helper()
	sub, err := w.q.Create(w.ctx, w.p, core.SubscriptionRequest{})
	if err != nil {
		w.t.Fatal(err)
	}
	return sub.ID
}

// enqueue queues n new service events and returns their ids.
func (w *queueWorld) enqueue(sub core.SubscriptionID, n int) []string {
	w.t.Helper()
	var evs []core.QueuedEvent
	var out []string
	for range n {
		w.next++
		item := strconv.Itoa(w.next)
		id, err := eventref.EventID(eventref.Item{Connection: "con_test", Type: "github.issue", ID: item, Version: "v1"})
		if err != nil {
			w.t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{"id": id, "type": "issue.updated", "time": "2026-12-06T09:00:00Z",
			"seen": "2026-12-06T09:00:01Z", "taint": "none",
			"source":  map[string]any{"connection": "con_test", "kind": "github.issue.changed"},
			"subject": map[string]any{"type": "github.issue", "id": item, "url": "https://example.test/" + item}})
		if err != nil {
			w.t.Fatal(err)
		}
		evs = append(evs, core.QueuedEvent{ID: id, Type: "issue.updated", Source: w.src, Taint: core.TaintNone, Body: body})
		out = append(out, id)
	}
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		return w.q.Enqueue(w.ctx, q, w.wsp, sub, evs)
	}); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// unacked is what a fresh read without a cursor returns.
func (w *queueWorld) unacked(sub core.SubscriptionID) []string {
	w.t.Helper()
	page, err := w.q.Read(w.ctx, w.p, sub, "", 500, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, raw := range page.Events {
		var e struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &e)
		out = append(out, e.ID)
	}
	return out
}

func (w *queueWorld) consumer(sub core.SubscriptionID, o kevents.Options) *kevents.Consumer {
	w.t.Helper()
	o.MinBackoff, o.MaxBackoff, o.AckInterval, o.Wait = 5*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond, time.Second
	c, err := kevents.New(w.hc, w.srv.URL, string(sub), o)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

// TestSDKConsumerAgainstTheGateway: both modes read every event once and in order through a dropped connection,
// acknowledge all of it, and Max ending inside a page acknowledges exactly what was handled.
func TestSDKConsumerAgainstTheGateway(t *testing.T) {
	w := newQueueWorld(t)
	for _, mode := range []kevents.Mode{kevents.LongPoll, kevents.Stream} {
		t.Run(mode.String(), func(t *testing.T) {
			sub := w.subscription()
			want := w.enqueue(sub, 3)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var (
				mu  sync.Mutex
				got []string
			)
			done, added := make(chan error, 1), make(chan struct{})
			go func() {
				done <- w.consumer(sub, kevents.Options{Mode: mode}).Run(ctx, func(_ context.Context, e kevents.Event) error {
					mu.Lock()
					defer mu.Unlock()
					got = append(got, e.ID)
					if len(got) == 3 {
						go func() {
							w.srv.CloseClientConnections() // a dropped connection
							want2 := w.enqueue(sub, 3)
							mu.Lock()
							want = append(want, want2...)
							mu.Unlock()
							close(added)
						}()
					}
					if len(got) == 6 {
						cancel()
					}
					return nil
				})
			}()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("Run: %v", err)
			}
			<-added
			mu.Lock()
			defer mu.Unlock()
			if len(got) != 6 {
				t.Fatalf("handled %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("handled %v, want %v", got, want)
				}
			}
			if left := w.unacked(sub); len(left) != 0 {
				t.Fatalf("unacked %v", left)
			}

			// Max inside a page: 2 of 5 handled and acknowledged.
			five := w.enqueue(sub, 5)
			var handled []string
			if err := w.consumer(sub, kevents.Options{Mode: mode, Max: 2}).Run(context.Background(),
				func(_ context.Context, e kevents.Event) error { handled = append(handled, e.ID); return nil }); err != nil {
				t.Fatalf("Run with Max: %v", err)
			}
			if len(handled) != 2 || handled[0] != five[0] || handled[1] != five[1] {
				t.Fatalf("handled %v", handled)
			}
			if left := w.unacked(sub); len(left) != 3 || left[0] != five[2] {
				t.Fatalf("unacked %v, want %v", left, five[2:])
			}
			if err := w.consumer(sub, kevents.Options{Mode: mode, Max: 3}).Run(context.Background(),
				func(context.Context, kevents.Event) error { return nil }); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Through the real queue, concurrent creations with one key make one subscription, and an app that holds only
// events:read looks its key up.
func TestIdempotentSubscriptionOnTheRealQueue(t *testing.T) {
	w := newQueueWorld(t)
	id := oneCreated(t, func() resp {
		return w.api.send(w.p, http.MethodPost, "/v1/subscriptions", map[string]any{"name": "board"}, "Idempotency-Key", "k1")
	})
	page, err := w.q.List(w.ctx, w.p, 10, "")
	if err != nil || len(page.Items) != 1 || string(page.Items[0].ID) != id {
		t.Fatalf("subscriptions: %+v %v", page.Items, err)
	}
	r := w.api.send(w.p, http.MethodGet, "/v1/idempotency-key", nil, "Idempotency-Key", "k1")
	var o gen.IdempotencyOutcome
	r.json(&o)
	if r.code != http.StatusOK || o.State != gen.IdempotencyOutcomeStateDone || deref(o.Subscription) != id {
		t.Fatalf("lookup: %d %s", r.code, r.body)
	}
}
