package managed_test

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

func connectReturnData(t *testing.T, w *connectWorld, id string) map[string]any {
	t.Helper()
	var out map[string]any
	err := w.st.WithWorkspace(t.Context(), w.workspace.ID, func(q *store.Queries) error {
		r, err := q.ConnectSessionGet(t.Context(), string(w.workspace.ID), id)
		if err != nil {
			return err
		}
		aad := aead.Frame(string(keywrap.PurposeData), string(w.workspace.ID), "connect_sessions", id, "private_enc", "1")
		dek, err := w.km.OpenDEKIn(t.Context(), q, w.workspace.ID, keys.Wrapped{DEK: r.PrivateWdek, KeyRef: r.PrivateKref}, aad)
		if err != nil {
			return err
		}
		defer clear(dek)
		raw, err := aead.OpenWithKey(dek, r.PrivateEnc, aad)
		if err != nil {
			return err
		}
		defer clear(raw)
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A final decision erases local callback inputs and unaccepted identity before any broker cleanup can answer.
func TestConnectEndDiscardsTransientData(t *testing.T) {
	for _, ending := range []string{"cancel", "expiry", "refusal", "restore", "remove"} {
		t.Run(ending, func(t *testing.T) {
			w := newConnectWorld(t)
			s := w.create()
			cookie, state := w.start(s)
			if err := w.engine.Callback(t.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("callback_code"), "", ""); err != nil {
				t.Fatal(err)
			}
			if ending == "restore" || ending == "remove" {
				w.stageAfterCallback(s.ID)
			}
			if n := w.fix.Count(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2 AND transient_enc IS NOT NULL`, string(w.workspace.ID), s.ID); n != 1 {
				t.Fatal("no disposable data before ending")
			}
			w.pool.unavailable = true
			switch ending {
			case "cancel":
				if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, s.ID); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				w.clock.Advance(11 * time.Minute)
				w.get(s.ID)
			case "refusal":
				w.pool.unavailable = false
				w.pool.answer = func(v *managed.StagingResult) {
					v.Status, v.Code, v.FailureClass, v.Account = "dropped", "probe_failed", "rejected", nil
				}
				w.run(s.ID)
			case "restore":
				if _, err := managed.EndConnectSessionsForRestore(t.Context(), w.st, []core.WorkspaceID{w.workspace.ID}); err != nil {
					t.Fatal(err)
				}
			case "remove":
				if _, err := w.ws.RemoveUser(t.Context(), w.by, w.workspace.ID, "u1"); err != nil {
					t.Fatal(err)
				}
			}
			if n := w.fix.Count(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2 AND transient_enc IS NULL AND transient_wdek IS NULL AND transient_kref IS NULL AND account_hash IS NULL AND canonical='' AND ended_at IS NOT NULL`, string(w.workspace.ID), s.ID); n != 1 {
				t.Fatal("ending retained disposable data")
			}
			data := connectReturnData(t, w, s.ID)
			for _, field := range []string{"callback_code", "callback_issuer", "oauth_state", "authorize_url", "account"} {
				if data[field] != nil {
					t.Fatal("return data retained disposable field", field)
				}
			}
			if data["return_url"] != "https://product.test/connected" || data["state"] == "" {
				t.Fatal("ending discarded the product return")
			}
		})
	}
}
func (w *connectWorld) stageAfterCallback(id string) {
	w.Helper()
	w.run(id)
	if w.get(id).State != "awaiting_completion" {
		w.Fatal("callback not staged")
	}
}

// Polls and waits must not produce row versions or key wraps; claiming a lease changes only public work fields.
func TestConnectUnchangedReadsAndLeaseKeepCiphertext(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	snapshot := func() any {
		return w.fix.Scalar(`SELECT ROW(xmin::text,encode(private_enc,'hex'),encode(private_wdek,'hex'),encode(transient_enc,'hex'),encode(transient_wdek,'hex'))::text FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID)
	}
	before := snapshot()
	for range 4 {
		w.get(s.ID)
		if _, err := w.engine.Browser(t.Context(), w.workspace.ID, s.ID, cookie); err != nil {
			t.Fatal(err)
		}
		w.run(s.ID)
	}
	if snapshot() != before {
		t.Fatal("unchanged polls rewrote state or ciphertext")
	}
	if err := w.engine.Callback(t.Context(), w.workspace.ID, s.ID, cookie, state, canary.New("callback_code"), "", ""); err != nil {
		t.Fatal(err)
	}
	cipher := w.fix.Scalar(`SELECT encode(private_enc,'hex')||encode(private_wdek,'hex')||encode(transient_enc,'hex')||encode(transient_wdek,'hex') FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID)
	entered, release := make(chan struct{}), make(chan struct{})
	w.pool.blocked = func(managed.StagingAction) { close(entered); <-release }
	done := make(chan error, 1)
	go func() { done <- w.engine.Run(t.Context(), w.workspace.ID, s.ID) }()
	<-entered
	if got := w.fix.Scalar(`SELECT encode(private_enc,'hex')||encode(private_wdek,'hex')||encode(transient_enc,'hex')||encode(transient_wdek,'hex') FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), s.ID); got != cipher {
		t.Error("lease re-encrypted private data")
	}
	before = snapshot()
	w.get(s.ID)
	w.run(s.ID)
	if snapshot() != before {
		t.Error("lease wait wrote state")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func returnCode(t *testing.T, p managed.ConnectPage) string {
	t.Helper()
	u, err := url.Parse(p.ReturnURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("code")
}

// An explicit cookie-bound retry recovers a lost answer, without letting GET or an earlier tab replace the latest code.
func TestConnectReturnRetryLastCodeWins(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	cookie, state := w.start(s)
	lost := w.stage(s, cookie, state)
	deadline := *w.get(s.ID).Deadline
	if _, err := w.engine.RetryReturn(t.Context(), w.workspace.ID, s.ID, "wrong"); err == nil {
		t.Fatal("another browser replaced the code")
	}
	p, err := w.engine.RetryReturn(t.Context(), w.workspace.ID, s.ID, cookie)
	if err != nil {
		t.Fatal(err)
	}
	first := returnCode(t, p)
	p, err = w.engine.RetryReturn(t.Context(), w.workspace.ID, s.ID, cookie)
	if err != nil {
		t.Fatal(err)
	}
	last := returnCode(t, p)
	if first == "" || last == "" || first == last || last == lost {
		t.Fatal("retry did not replace code")
	}
	for _, code := range []string{lost, first} {
		_, err = w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1")
		want(t, err, problem.ConnectCodeInvalid)
	}
	p, err = w.engine.Browser(t.Context(), w.workspace.ID, s.ID, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if returnCode(t, p) != "" {
		t.Fatal("plain load replaced code")
	}
	if !w.get(s.ID).Deadline.Equal(deadline) {
		t.Fatal("retry renewed deadline")
	}
	if _, err = w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, last, "u1"); err != nil {
		t.Fatal(err)
	}
	_, err = w.engine.RetryReturn(t.Context(), w.workspace.ID, s.ID, cookie)
	want(t, err, problem.ConnectCodeInvalid)
	w.run(s.ID)
	got := w.get(s.ID)
	if got.State != "completed" || got.Connection == nil {
		t.Fatal("recovered completion failed")
	}
	data := connectReturnData(t, w, s.ID)
	if data["account"] == nil {
		t.Fatal("accepted account was discarded")
	}
}

// All local deadlines are enforced before any pool is called, and a slow pool leaves capacity for healthy work.
func TestConnectSlowPoolDoesNotDelayDeadlinesOrOtherPools(t *testing.T) {
	w := newConnectWorld(t)
	sessions := []managed.ConnectSession{w.create(), w.create(), w.create()}
	slices.SortFunc(sessions, func(a, b managed.ConnectSession) int { return strings.Compare(a.ID, b.ID) })
	slow, next, expired := sessions[0], sessions[1], sessions[2]
	w.start(slow)
	w.start(next)
	if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, slow.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, next.ID); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(11 * time.Minute)
	entered, release, healthy := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w.pool.blockedContext = func(ctx context.Context, a managed.StagingAction) {
		if a.Binding.Session == slow.ID {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		if a.Binding.Session == next.ID {
			close(healthy)
		}
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() { done <- w.engine.Round(ctx, w.workspace.ID) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("round did not reach broker")
	}
	if got := w.fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), expired.ID); got != "expired" {
		t.Error("deadline waited for broker")
	}
	select {
	case <-healthy:
	case <-ctx.Done():
		t.Error("healthy pool waited for slow pool")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A bounded round admits at most eight calls, then gives unstarted older work priority after its leases expire.
func TestConnectRoundBoundAndFairRetry(t *testing.T) {
	w := newConnectWorld(t)
	sessions := make([]managed.ConnectSession, 10)
	for i := range sessions {
		sessions[i] = w.create()
		w.start(sessions[i])
		if _, err := w.engine.Cancel(t.Context(), w.by, w.workspace.ID, sessions[i].ID); err != nil {
			t.Fatal(err)
		}
	}
	w.clock.Advance(time.Second)
	entered := make(chan string, 10)
	var mu sync.Mutex
	active, peak := 0, 0
	w.pool.blockedContext = func(ctx context.Context, a managed.StagingAction) {
		mu.Lock()
		active++
		peak = max(peak, active)
		mu.Unlock()
		entered <- a.Binding.Session
		<-ctx.Done()
		mu.Lock()
		active--
		mu.Unlock()
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.engine.Round(ctx, w.workspace.ID) }()
	selected := map[string]bool{}
	for range 8 {
		selected[<-entered] = true
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled round succeeded")
	}
	if peak != 8 {
		t.Fatal("wrong concurrency bound", peak)
	}
	var waiting []string
	for _, s := range sessions {
		if !selected[s.ID] {
			waiting = append(waiting, s.ID)
		}
	}
	if len(waiting) != 2 {
		t.Fatal("wrong initial batch size")
	}
	w.clock.Advance(time.Minute)
	w.pool.blockedContext = nil
	var due []string
	if err := w.st.WithWorkspace(t.Context(), w.workspace.ID, func(q *store.Queries) (err error) {
		due, err = q.ConnectSessionDue(t.Context(), string(w.workspace.ID), w.clock.Now())
		return
	}); err != nil {
		t.Fatal(err)
	}
	if len(due) != 10 {
		t.Fatal("round lost due work")
	}
	for _, id := range due[:2] {
		if id != waiting[0] && id != waiting[1] {
			t.Fatal("failed prefix overtook older waiting work")
		}
	}
	if err := w.engine.Round(t.Context(), w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if n := w.fix.Count(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2 AND action=''`, string(w.workspace.ID), s.ID); n != 1 {
			t.Fatal("round did not heal interrupted cleanup")
		}
	}
}

// The runtime must wake for a lease before a user's later deadline, then keep the accepted result only for its retention.
func TestConnectNextSchedulesActionLeaseAndRetention(t *testing.T) {
	w := newConnectWorld(t)
	s := w.create()
	next := func() time.Duration {
		t.Helper()
		d, err := w.engine.Next(t.Context(), w.workspace.ID)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := next(); d != 10*time.Minute {
		t.Fatalf("new link next round = %s", d)
	}
	cookie, state := w.start(s)
	if d := next(); d != 10*time.Minute {
		t.Fatalf("started next round = %s", d)
	}
	code := w.stage(s, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	lease := w.clock.Now().Add(25 * time.Second)
	w.fix.Exec(`UPDATE connect_sessions SET lease_until = $1 WHERE workspace_id = $2 AND id = $3`, lease, string(w.workspace.ID), s.ID)
	if d := next(); d != 25*time.Second {
		t.Fatalf("leased activation next round = %s", d)
	}
	w.clock.Advance(26 * time.Second)
	w.run(s.ID)
	if d := next(); d != 7*24*time.Hour {
		t.Fatalf("completed retention next round = %s", d)
	}
	w.clock.Advance(7*24*time.Hour + time.Second)
	if err := w.engine.Round(t.Context(), w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	if d := next(); d != 0 {
		t.Fatalf("pruned session still schedules work in %s", d)
	}
}
