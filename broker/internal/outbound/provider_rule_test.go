package outbound_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

func demoRule(from time.Time) manifest.ProviderRule {
	return manifest.ProviderRule{Use: grant.UseAgent, Way: manifest.WayTool, From: from.Format(time.RFC3339), Provider: "Demo",
		URL: "https://demo.example/terms"}
}

// ruledWorld is a world in which GitHub has a rule that begins in half an hour, and what makes it begin. Only the outbound's
// clock passes the date: for the executor, which checked the call before, it is still to come.
func ruledWorld(t *testing.T, ms *state.Manifests) (*world, func()) {
	t.Helper()
	m, ok := ms.Get("github", 1)
	if !ok {
		t.Fatal("no manifest")
	}
	m.Manifest.ProviderRules = []manifest.ProviderRule{demoRule(time.Now().Add(30 * time.Minute))}
	var ahead atomic.Int64
	w := newWorldClock(t, ms, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
	return w, func() { ahead.Store(int64(31 * time.Minute)) }
}

// A call that was checked before the date and waited, for its rate say, isn't sent after it. The refusal names the rule.
func TestRuleBeginsWhileACallWaits(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	must(t, err)
	w, begin := ruledWorld(t, ms)
	con := w.mcpConnection("github", nil)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	begin()
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	for what, r := range map[string]verify.Result{"a read": w.get(con), "a write": w.comment(con), "a raw request": w.call(con, "http.raw", issueGet(), "read")} {
		expect(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalProviderRule)
		if d := r.Frame.GetRefusalDetail(); !strings.Contains(d, "Demo's rule (https://demo.example/terms)") {
			t.Errorf("%s: detail %q", what, d)
		}
		if rc := w.receipt(r); rc.Out != "refused" || rc.Ref != grant.RefusalProviderRule {
			t.Errorf("%s: receipt %+v", what, rc)
		}
	}
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - before; n != 0 {
		t.Errorf("%d requests reached the API", n)
	}
	expect(t, w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`), brokerv1.ExecResult_OK, "")
}

// The rule begins between a request that the service answered 401 and its repetition with the renewed token: nothing more is
// sent, and the call ends with that answer, not with a refusal that says nothing was sent.
func TestRuleBeginsBeforeTheSecondRequest(t *testing.T) {
	w, begin := ruledWorld(t, manifests(t))
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	renewed := false
	w.env.OAuth.OnIssue = func() { renewed = true; begin() }
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	r := w.get(con)
	if !renewed {
		t.Fatal("the call didn't renew")
	}
	if r.Frame.GetStatus() != brokerv1.ExecResult_OK || r.Frame.GetHttp().GetStatus() != http.StatusUnauthorized {
		t.Errorf("%s %q %d, want the service's 401", r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetHttp().GetStatus())
	}
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - before; n != 1 {
		t.Errorf("%d requests reached the API, want 1", n)
	}
}

// The rule begins while the service answers with a redirect. It isn't followed, neither for a file, with the credential or without,
// nor for an ordinary read. The first request was sent, so the outcome isn't the refusal that says nothing was.
func TestRuleBeginsBeforeARedirectIsFollowed(t *testing.T) {
	var ahead atomic.Int64
	w := newFWorldClock(t, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
	con := w.fconn("filesvc", filesCeiling(4), newSecret("rule"))
	m, ok := w.state.Manifests().Get("filesvc", 1)
	if !ok {
		t.Fatal("no manifest")
	}
	m.Manifest.ProviderRules = []manifest.ProviderRule{demoRule(time.Now().Add(30 * time.Minute))}
	rec, _, err := w.state.Record(con)
	must(t, err)
	file := func(op string) func(string) (brokerv1.ExecResult_Status, string) {
		return func(url string) (brokerv1.ExecResult_Status, string) {
			return w.run(step{con: con, op: op, url: url, redir: u64(1)}).status()
		}
	}
	read := func(url string) (brokerv1.ExecResult_Status, string) {
		c := callFor(rec, m, httpReq{method: http.MethodGet, url: url})
		c.Redirects = 1
		c.Grant.Act.Consumer = "app_01"
		_, err := w.out.Do(w.ctx, c)
		if err == nil {
			return brokerv1.ExecResult_OK, ""
		}
		if !sent(err) {
			t.Errorf("a read says that nothing was sent: %v", err)
		}
		return brokerv1.ExecResult_FAILED, code(err)
	}
	for _, c := range []struct {
		what, first, second string
		send                func(url string) (brokerv1.ExecResult_Status, string)
		refusal             string
	}{
		{"a file", hostAPI + "/files/1/content", hostAPI + "/files/2/content", file("filesvc.file.download@1"), grant.RefusalRedirectRefused},
		{"a file without the credential", hostStore + "/s/1", hostStore + "/s/2", file("filesvc.signed.download@1"), grant.RefusalRedirectRefused},
		{"a read", hostAPI + "/items/1", hostAPI + "/items/2", read, grant.RefusalUpstreamError},
	} {
		var crossing atomic.Bool
		w.svc.handle(c.first, func(rw http.ResponseWriter, r *http.Request) {
			if crossing.Load() {
				ahead.Store(int64(31 * time.Minute))
			}
			redirectTo("https://"+c.second)(rw, r)
		})
		w.svc.handle(c.second, serve([]byte("data"), "text/plain"))
		for _, cross := range []bool{false, true} {
			crossing.Store(cross)
			ahead.Store(0)
			w.svc.reset()
			want, wantRefusal, hits := brokerv1.ExecResult_OK, "", 2
			if cross {
				want, wantRefusal, hits = brokerv1.ExecResult_FAILED, c.refusal, 1
			}
			st, refusal := c.send("https://" + c.first)
			if n := len(w.svc.all()); st != want || refusal != wantRefusal || n != hits {
				t.Errorf("%s, crossing the date %t: %s %q, %d requests", c.what, cross, st, refusal, n)
			}
		}
	}
}
