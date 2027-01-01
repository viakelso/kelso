package admin_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/hpke"
)

func (w *world) health(ref string) gen.ConnectionHealthReport {
	w.t.Helper()
	res, err := w.admin.GetConnectionHealth(w.as(), gen.GetConnectionHealthRequestObject{Connection: ref})
	if err != nil {
		w.t.Fatal(err)
	}
	return gen.ConnectionHealthReport(res.(gen.GetConnectionHealth200JSONResponse))
}

func codes(r gen.ConnectionHealthReport) []string {
	var out []string
	for _, i := range r.Issues {
		out = append(out, string(i.Code)+"/"+string(i.Fix.Action))
	}
	return out
}

func wantIssues(t *testing.T, r gen.ConnectionHealthReport, state gen.ConnectionHealthReportState, want ...string) {
	t.Helper()
	got := codes(r)
	if r.State != state || len(got) != len(want) {
		t.Fatalf("state %s issues %v, want %s %v", r.State, got, state, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("state %s issues %v, want %s %v", r.State, got, state, want)
		}
	}
}

// TestConnectionHealth follows one connection through the states its owner sees: no credential; a pasted one the
// broker accepted; a call the policy denied (the fix names the op); the service refusing the credential (a new
// paste, the way it was set); a rate limit while it lasts; the broker going offline; and a disabled connection.
// The activity comes from the pipeline's recorder on the real store, as in the gateway.
func TestConnectionHealth(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)

	r := w.health("work")
	if r.Connection != c.Id || r.Label != "work" || r.Connector != "github" || !r.Broker.Online || r.Broker.Id == nil ||
		*r.Broker.Id != string(w.broker.brk) || r.Credential.Source != gen.ConnectionHealthCredentialSourceUnknown {
		t.Fatalf("%+v", r)
	}
	wantIssues(t, r, gen.ConnectionHealthReportStateFailing, "credential_missing/add_credential")

	tg, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	if _, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.(gen.GetSealTarget200JSONResponse).Broker, Op: gen.Put,
			Slot: "default", Sealed: sealed, Number: testNumber}}); err != nil {
		t.Fatal(err)
	}
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateOk)
	if r.Credential.Source != gen.ConnectionHealthCredentialSourcePasted || r.Credential.State != gen.ConnectionHealthCredentialStateOk {
		t.Fatalf("credential %+v", r.Credential)
	}

	act := pipeline.StoreActivity{}
	at := time.Now().UTC().Truncate(time.Second)
	fail := func(code, detail, refusal string, until *time.Time) {
		at = at.Add(time.Minute)
		w.q(func(q *store.Queries) error {
			return act.CallFailed(w.ctx, q, store.ConnectionActivityErrorParams{WorkspaceID: string(w.wsp), ConnectionID: c.Id,
				Now: at, Code: code, Detail: detail, Refusal: refusal, Op: "github.issue.create@1", Call: ids.New(ids.PrefixCall),
				RateLimitedUntil: until})
		})
	}
	ok := func() {
		at = at.Add(time.Minute)
		w.q(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, core.ConnectionID(c.Id), at) })
	}

	fail(string(problem.PolicyDenied), "no-writes", "", nil)
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateAttention, "policy_denied/policy_rule")
	if cmd := r.Issues[0].Fix.Command; cmd == nil || *cmd != "kelso policy explain --connection work --op github.issue.create" {
		t.Fatalf("fix %+v", r.Issues[0].Fix)
	}
	if e := r.Calls.LastError; e == nil || e.Code != gen.ErrorCode(problem.PolicyDenied) || e.Detail == nil || *e.Detail != "no-writes" || e.Call == nil {
		t.Fatalf("last error %+v", e)
	}

	ok() // a later call worked: the denial is history
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateOk)
	if r.Calls.LastOkAt == nil || r.Calls.LastError == nil {
		t.Fatalf("calls %+v", r.Calls)
	}

	fail(string(problem.UpstreamError), "auth_invalid", "", nil)
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateFailing, "credential_rejected/repaste")
	if r.Credential.State != gen.ConnectionHealthCredentialStateRejected {
		t.Fatalf("credential %+v", r.Credential)
	}

	until := time.Now().Add(time.Hour)
	fail(string(problem.RateLimited), "", "rate_limited", &until)
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateAttention, "rate_limited/wait")
	if r.Calls.RateLimitedUntil == nil {
		t.Fatalf("calls %+v", r.Calls)
	}

	// last_ok_at moves at most once a minute, except past a newer failure.
	okAt := func(t time.Time) {
		w.q(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, core.ConnectionID(c.Id), t) })
	}
	okAt(at.Add(time.Second))
	if r = w.health("work"); r.Calls.LastOkAt == nil || !r.Calls.LastOkAt.Equal(at.Add(time.Second)) {
		t.Fatalf("after a failure: last ok %v", r.Calls.LastOkAt)
	}
	okAt(at.Add(10 * time.Second))
	if r = w.health("work"); !r.Calls.LastOkAt.Equal(at.Add(time.Second)) {
		t.Fatalf("within a minute: last ok %v", r.Calls.LastOkAt)
	}
	okAt(at.Add(2 * time.Minute))
	if r = w.health("work"); !r.Calls.LastOkAt.Equal(at.Add(2 * time.Minute)) {
		t.Fatalf("a minute later: last ok %v", r.Calls.LastOkAt)
	}
	at = at.Add(2 * time.Minute)
	fail(string(problem.RateLimited), "", "rate_limited", &until)

	w.broker.Disconnect(w.wsp, w.broker.brk)
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateFailing, "broker_offline/broker_online", "rate_limited/wait")
	if r.Broker.Refused != nil {
		t.Fatalf("refused for %q", *r.Broker.Refused)
	}

	// A broker the gateway refuses is as offline as one that is switched off: only the reason says that starting it won't help.
	w.broker.mu.Lock()
	w.broker.refused = "it is too old"
	w.broker.mu.Unlock()
	r = w.health("work")
	wantIssues(t, r, gen.ConnectionHealthReportStateFailing, "broker_offline/broker_online", "rate_limited/wait")
	if r.Broker.Refused == nil || *r.Broker.Refused != "it is too old" || !strings.Contains(r.Issues[0].Summary, "it is too old") {
		t.Fatalf("%+v", r)
	}
	got, err := w.admin.GetBroker(w.as(), gen.GetBrokerRequestObject{Broker: string(w.broker.brk)})
	if err != nil {
		t.Fatal(err)
	}
	if b := gen.Broker(got.(gen.GetBroker200JSONResponse)); b.Refused == nil || *b.Refused != "it is too old" {
		t.Fatalf("%+v", b)
	}

	// The list holds the same report.
	res, err := w.admin.ListConnectionHealth(w.as(), gen.ListConnectionHealthRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	list := res.(gen.ListConnectionHealth200JSONResponse)
	if len(list.Items) != 1 || list.Items[0].Connection != c.Id || list.Items[0].State != r.State || list.GeneratedAt.IsZero() {
		t.Fatalf("%+v", list)
	}

	_, err = w.admin.GetConnectionHealth(w.as(), gen.GetConnectionHealthRequestObject{Connection: "nope"})
	if ke := (*kelso.Error)(nil); !errors.As(err, &ke) || ke.Code != problem.NotFound {
		t.Fatalf("unknown connection: %v", err)
	}
}

// TestConnectionActivityDoesNotSerialiseCalls: a call's activity write runs in its audit transaction, so one that
// changes nothing must not lock the row. While one transaction holds such a write open, another call on the same
// connection writes at once; under a lock it would wait for that commit. A burst of failures of one code writes the
// row once; another code, or one after a success, writes again.
func TestConnectionActivityDoesNotSerialiseCalls(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	act := pipeline.StoreActivity{}
	con := core.ConnectionID(c.Id)
	now := time.Now().UTC().Truncate(time.Millisecond)
	failed := func(at time.Time, code, call string) store.ConnectionActivityErrorParams {
		return store.ConnectionActivityErrorParams{WorkspaceID: string(w.wsp), ConnectionID: c.Id, Now: at, Code: code, Call: call}
	}

	// hold runs fn in a transaction and keeps it open until release.
	hold := func(fn func(q *store.Queries) error) (release func()) {
		t.Helper()
		started, done, errc := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			errc <- w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
				if err := fn(q); err != nil {
					return err
				}
				close(started)
				<-done
				return nil
			})
		}()
		select {
		case <-started:
		case err := <-errc:
			t.Fatalf("held transaction: %v", err)
		}
		var once sync.Once
		release = func() {
			once.Do(func() {
				close(done)
				if err := <-errc; err != nil {
					t.Errorf("held transaction: %v", err)
				}
			})
		}
		t.Cleanup(release) // a failed check below mustn't leave it open
		return release
	}
	// promptly runs fn in its own transaction, which must not wait for a held one.
	promptly := func(what string, fn func(ctx context.Context, q *store.Queries) error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
		defer cancel()
		start := time.Now()
		if err := w.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error { return fn(ctx, q) }); err != nil {
			t.Fatalf("%s waited %v for the held transaction: %v", what, time.Since(start), err)
		}
	}

	w.q(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, con, now) })
	release := hold(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, con, now.Add(time.Second)) })
	promptly("a successful call", func(ctx context.Context, q *store.Queries) error {
		return act.CallOK(ctx, q, w.wsp, con, now.Add(2*time.Second))
	})
	release()

	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(now.Add(3*time.Second), "transient", "call_first"))
	})
	release = hold(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(now.Add(4*time.Second), "transient", "call_held"))
	})
	promptly("a failed call", func(ctx context.Context, q *store.Queries) error {
		return act.CallFailed(ctx, q, failed(now.Add(5*time.Second), "transient", "call_burst"))
	})
	release()
	if e := w.health("work").Calls.LastError; e == nil || e.Call == nil || *e.Call != "call_first" {
		t.Fatalf("a burst of one code rewrote the row: %+v", e)
	}

	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(now.Add(6*time.Second), "timeout", "call_other"))
	})
	if e := w.health("work").Calls.LastError; e == nil || string(e.Code) != "timeout" || *e.Call != "call_other" {
		t.Fatalf("another code: %+v", e)
	}
	w.q(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, con, now.Add(7*time.Second)) })
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(now.Add(8*time.Second), "timeout", "call_after_ok"))
	})
	r := w.health("work")
	if e := r.Calls.LastError; e == nil || *e.Call != "call_after_ok" || !r.Calls.LastOkAt.Equal(now.Add(7*time.Second)) {
		t.Fatalf("after a success: %+v", r.Calls)
	}

	// Within the burst window, a failure of the same code with another detail or refusal is another issue (the
	// credential refused, not a broken file body; a ceiling, not an account mismatch): it is written.
	failedWith := func(at time.Time, code, detail, refusal, call string) store.ConnectionActivityErrorParams {
		p := failed(at, code, call)
		p.Detail, p.Refusal = detail, refusal
		return p
	}
	lastCall := func(what, want string) {
		t.Helper()
		if e := w.health("work").Calls.LastError; e == nil || e.Call == nil || *e.Call != want {
			t.Fatalf("%s: last error %+v, want call %s", what, e, want)
		}
	}
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failedWith(now.Add(9*time.Second), "upstream_error", "file body: cut", "", "call_body"))
	})
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failedWith(now.Add(10*time.Second), "upstream_error", "auth_invalid", "", "call_auth"))
	})
	lastCall("same code, new detail", "call_auth")
	if r := w.health("work"); !slices.ContainsFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool {
		return i.Code == gen.ConnectionHealthIssueCodeCredentialRejected
	}) {
		t.Fatalf("an auth_invalid failure within the burst window raised no issue: %+v", r.Issues)
	}
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failedWith(now.Add(11*time.Second), "broker_refused", "", "ceiling_denied", "call_ceiling"))
	})
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failedWith(now.Add(12*time.Second), "broker_refused", "", "account_mismatch", "call_mismatch"))
	})
	lastCall("same code, new refusal", "call_mismatch")

	// A benign failure (the caller's: not_found) doesn't replace a recent failure that raises an issue.
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(now.Add(13*time.Second), "not_found", "call_benign_early"))
	})
	lastCall("a benign failure after a real one", "call_mismatch")

	// Traffic that alternates successes and benign failures: once the benign failure is recorded and a success
	// after it, neither rewrites (nor locks) the row for a minute.
	b := now.Add(80 * time.Second)
	w.q(func(q *store.Queries) error { return act.CallFailed(w.ctx, q, failed(b, "not_found", "call_benign")) })
	lastCall("a benign failure a minute after the last", "call_benign")
	w.q(func(q *store.Queries) error { return act.CallOK(w.ctx, q, w.wsp, con, b.Add(time.Second)) })
	release = hold(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(b.Add(2*time.Second), "invalid_input", "call_benign_held"))
	})
	for i := range 3 {
		at := b.Add(time.Duration(3+2*i) * time.Second)
		promptly("a success between benign failures", func(ctx context.Context, q *store.Queries) error {
			return act.CallOK(ctx, q, w.wsp, con, at)
		})
		promptly("a benign failure between successes", func(ctx context.Context, q *store.Queries) error {
			return act.CallFailed(ctx, q, failed(at.Add(time.Second), "not_found", "call_benign_burst"))
		})
	}
	release()
	r = w.health("work")
	if e := r.Calls.LastError; e == nil || *e.Call != "call_benign" || !r.Calls.LastOkAt.Equal(b.Add(time.Second)) {
		t.Fatalf("alternating benign traffic rewrote the row: %+v", r.Calls)
	}
	// A real failure is written at once, and a benign one again after a minute.
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(b.Add(20*time.Second), "transient", "call_real"))
	})
	lastCall("a real failure after a benign one", "call_real")
	w.q(func(q *store.Queries) error {
		return act.CallFailed(w.ctx, q, failed(b.Add(81*time.Second), "not_found", "call_benign_later"))
	})
	lastCall("a benign failure a minute later", "call_benign_later")
}

// Who set a connection's credential is the person who pasted it or began the sign-in, also when another instance got the service's
// answer. A check, like a renewal, is no sign-in and leaves it; a sign-in begun on the broker's host makes it unknown.
func TestWhoSetTheCredential(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	by := func() string {
		t.Helper()
		var out string
		w.q(func(q *store.Queries) error {
			rows, err := q.ConnectionActivityList(w.ctx, string(w.wsp), []string{c.Id})
			if err == nil && len(rows) == 1 && rows[0].CredentialSetBy != nil {
				out = *rows[0].CredentialSetBy
			}
			return err
		})
		return out
	}
	other, err := admin.New(w.cfg)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(at *admin.Admin) {
		t.Helper()
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		state := strings.TrimPrefix(res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
		if _, err := at.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("good")}}); err != nil {
			t.Fatal(err)
		}
	}
	if by() != "" {
		t.Fatalf("before any credential: %q", by())
	}
	for i, at := range []*admin.Admin{w.admin, other} {
		signIn(at)
		if by() != string(w.owner) {
			t.Fatalf("signed in at instance %d: %q", i, by())
		}
		somebody := w.join("cy" + strconv.Itoa(i))
		w.q(func(q *store.Queries) error { // a check by somebody else
			return q.ConnectionActivityCredential(w.ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(w.wsp), ConnectionID: c.Id,
				SetBy: string(somebody)})
		})
		if by() != string(w.owner) {
			t.Fatalf("after a check: %q", by())
		}
		w.q(func(q *store.Queries) error {
			return q.ConnectionActivityCredential(w.ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(w.wsp), ConnectionID: c.Id,
				Source: "oauth", SetBy: string(w.broker.brk)}) // begun on the broker's host
		})
		if by() != "" {
			t.Fatalf("after a sign-in on the host: %q", by())
		}
	}
}
