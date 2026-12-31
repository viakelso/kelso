package mcpserver_test

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

const listenBody = `{"jsonrpc":"2.0","id":9,"method":"subscriptions/listen","params":{` + meta +
	`,"notifications":{"toolsListChanged":true}}}`

// listen opens a subscriptions/listen stream as p and waits for its first event (the acknowledgement); the caller
// reads the rest of the body.
func (w *world) listen(ctx context.Context, p core.Principal) *http.Response {
	w.t.Helper()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, w.srv.URL+mcpserver.Path, strings.NewReader(listenBody))
	if err != nil {
		w.t.Fatal(err)
	}
	h := append(w.as(p), "Content-Type", "application/json", "Accept", "application/json, text/event-stream",
		"Mcp-Protocol-Version", mcpserver.Revision, "Mcp-Method", "subscriptions/listen")
	for i := 0; i+1 < len(h); i += 2 {
		r.Header.Set(h[i], h[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	return res
}

// firstEvent reads up to the end of the first server-sent event.
func firstEvent(t *testing.T, res *http.Response) *bufio.Reader {
	t.Helper()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("listen: %d %s", res.StatusCode, b)
	}
	br := bufio.NewReader(res.Body)
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		if strings.TrimSpace(l) == "" {
			return br
		}
	}
}

// TestListenEndsWithItsAccess: an open subscriptions/listen stream ends, long before MaxListen, once its token's family is
// revoked or the token expires, with the request's result, which tells a client that it was no accident.
func TestListenEndsWithItsAccess(t *testing.T) {
	for name, expires := range map[string]time.Duration{"revoked": 0, "token expired": 500 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			p := w.principal()
			if expires > 0 {
				p.TokenExpiresAt = time.Now().Add(expires)
			}
			res := w.listen(t.Context(), p)
			defer res.Body.Close()
			br := firstEvent(t, res)
			ended := make(chan string, 1)
			go func() {
				b, _ := io.ReadAll(br)
				ended <- string(b)
			}()
			select {
			case <-ended:
				t.Fatal("the stream ended before its access")
			case <-time.After(200 * time.Millisecond):
			}
			if expires == 0 {
				if err := w.tokens.RevokeFamily(t.Context(), w.wsp, w.family, "test"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case rest := <-ended:
				if !strings.Contains(rest, `"id":9`) || !strings.Contains(rest, `"result"`) {
					t.Fatalf("the stream ended without its result: %q", rest)
				}
			case <-untilDeadline(t):
				t.Fatal("the stream outlived its access")
			}
		})
	}
}

// TestListenEndsAfterItsTime: a stream whose access goes on ends all the same, with the request's result.
func TestListenEndsAfterItsTime(t *testing.T) {
	w := newWorld(t)
	mcpserver.SetMaxListen(w.mcp, 500*time.Millisecond)
	began := time.Now()
	res := w.listen(t.Context(), w.principal())
	defer res.Body.Close()
	br := firstEvent(t, res)
	ended := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(br)
		ended <- string(b)
	}()
	select {
	case rest := <-ended:
		if !strings.Contains(rest, `"id":9`) || !strings.Contains(rest, `"result"`) || time.Since(began) < 500*time.Millisecond {
			t.Fatalf("after %v: %q", time.Since(began), rest)
		}
	case <-untilDeadline(t):
		t.Fatal("the stream has no end")
	}
}

// TestListenFollowsNarrowerAccess: a caller that loses a scope while its stream is open is told that its tools changed, and
// the stream ends once no scope of /mcp is left.
func TestListenFollowsNarrowerAccess(t *testing.T) {
	var scopes atomic.Pointer[[]string]
	w := newWorld(t, func(c *mcpserver.Config) {
		c.ListenPoll = mcpserver.MaxListenPoll
		c.Access = &fakes.AccessWatcher{Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
			if s := scopes.Load(); s != nil {
				p.Scopes = *s
			}
			return p, nil
		}}
	})
	res := w.listen(t.Context(), w.principal())
	defer res.Body.Close()
	br := firstEvent(t, res)
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			lines <- l
		}
	}()
	select {
	case l := <-lines:
		t.Fatalf("before anything changed: %q", l)
	case <-time.After(200 * time.Millisecond):
	}
	scopes.Store(&[]string{core.ScopeApprovalsWait}) // no catalog any more
	late := untilDeadline(t)
	soon := time.After(mcpserver.MaxListenPoll * 2 / 3) // told by the check of the access, not by the next poll of the catalog
	for told := false; !told; {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatal("the stream ended with scopes left")
			}
			told = strings.Contains(l, "notifications/tools/list_changed")
		case <-soon:
			t.Fatal("no list_changed after a lost scope")
		}
	}
	scopes.Store(&[]string{core.ScopeApprovalsDecide})
	for {
		select {
		case _, ok := <-lines:
			if !ok {
				return
			}
		case <-late:
			t.Fatal("the stream outlived the last scope of /mcp")
		}
	}
}

// TestListenNeedsALineage: a principal without a token family (nothing to re-check) gets no lasting stream. Its
// first lineage check ends the stream; on a loaded host that check can come before the acknowledgement is written,
// so the stream may end before its first event or right after it, and either way it ends.
func TestListenNeedsALineage(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.ListenPoll = 20 * time.Millisecond })
	p := w.principal()
	p.Family = ""
	res := w.listen(t.Context(), p)
	defer res.Body.Close()
	done := drain(t, res)
	select {
	case <-done:
	case <-untilDeadline(t):
		t.Fatal("stream without a lineage kept open")
	}
}

// drain checks that res is an event stream and reads it to its end in the background; the channel closes there.
func drain(t *testing.T, res *http.Response) <-chan struct{} {
	t.Helper()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("listen: %d %s", res.StatusCode, b)
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, res.Body); close(done) }()
	return done
}

// untilDeadline fires shortly before the test binary's -timeout (a minute from now without one): the bound for
// waiting on something that must happen, so a loaded host only makes the test slower, and a hang still fails
// with a message instead of the timeout's panic.
func untilDeadline(t *testing.T) <-chan time.Time {
	d := time.Minute
	if dl, ok := t.Deadline(); ok {
		d = time.Until(dl) * 9 / 10
	}
	return time.After(d)
}

// TestListenStreamsAreCapped: one principal holds at most MaxListens streams; another principal isn't affected.
func TestListenStreamsAreCapped(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.MaxListens = 1 })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := w.listen(ctx, w.principal())
	defer first.Body.Close()
	firstEvent(t, first)
	second := w.listen(ctx, w.principal())
	b, _ := io.ReadAll(second.Body)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(b), "rate_limited") {
		t.Fatalf("second stream: %d %s", second.StatusCode, b)
	}
	other := w.principal()
	other.ID = core.PrincipalID(ids.New(ids.PrefixUser))
	third := w.listen(ctx, other)
	defer third.Body.Close()
	firstEvent(t, third)
}

// TestRequestsAreRateLimitedPerPrincipal: past RequestLimit a principal gets 429 rate_limited with Retry-After;
// other principals keep their own budget.
func TestRequestsAreRateLimitedPerPrincipal(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.RequestLimit = mcpserver.RateLimit{Burst: 2, Every: time.Hour} })
	p := w.principal()
	for i := range 2 {
		if r := w.list(w.as(p)...); r.code != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, r.code, r.body)
		}
	}
	r := w.list(w.as(p)...)
	if r.code != http.StatusTooManyRequests || r.json()["code"] != "rate_limited" || r.h.Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d %v %s", r.code, r.h, r.body)
	}
	other := w.principal()
	other.ID = core.PrincipalID(ids.New(ids.PrefixUser))
	if r := w.list(w.as(other)...); r.code != http.StatusOK {
		t.Fatalf("another principal: %d %s", r.code, r.body)
	}
}

// TestApprovalWaitsAreCapped: one principal has at most MaxWaits kelso_approval_wait calls open; the next is a
// rate_limited error result at once, and a slot frees when a wait ends.
func TestApprovalWaitsAreCapped(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.MaxWaits = 1 })
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	ctx := t.Context()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	id := structured(t, res)["approval_id"].(string)
	wait := func(ctx context.Context, timeout int) (*mcp.CallToolResult, error) {
		return cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
			Arguments: map[string]any{"approval_id": id, "timeout_s": timeout}})
	}
	// Three at once: one holds the only slot for its whole timeout, the others are refused while it does.
	results := make(chan string, 3)
	for range 3 {
		go func() {
			res, err := wait(ctx, 2)
			switch {
			case err != nil:
				results <- err.Error()
			case res.IsError:
				results <- structured(t, res)["problem"].(map[string]any)["code"].(string)
			default:
				results <- structured(t, res)["status"].(string)
			}
		}()
	}
	got := map[string]int{}
	for range 3 {
		got[<-results]++
	}
	if got["approval_pending"] != 1 || got["rate_limited"] != 2 {
		t.Fatalf("concurrent waits: %v", got)
	}
	// A zero timeout reads the status without holding a slot; after the first wait ended, waiting works again.
	for _, timeout := range []int{0, 1} {
		res, err := wait(ctx, timeout)
		if err != nil || res.IsError || structured(t, res)["status"] != "approval_pending" {
			t.Fatalf("timeout %d: %v %+v", timeout, err, res)
		}
	}
}

// TestApprovalWaitEndsBeforeTheToken: a wait answers "still waiting" before its access token expires: as a tool result a
// refusal wouldn't make the client get a new token.
func TestApprovalWaitEndsBeforeTheToken(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	expires := time.Now().Add(3 * time.Second)
	p.TokenExpiresAt = expires
	cs := w.client(p, mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
		Arguments: map[string]any{"approval_id": structured(t, res)["approval_id"], "timeout_s": 30}})
	if err != nil || res.IsError || structured(t, res)["status"] != "approval_pending" || !time.Now().Before(expires) {
		t.Fatalf("%v before the expiry: %v %+v", time.Until(expires), err, res)
	}
}

// A client that only repeats the wait, as its answer says, doesn't spin through the last second of its token: the answer is
// held until the token is over, so the next call is refused at the boundary and gets a new one.
func TestApprovalWaitDoesNotSpinOnADyingToken(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	cs := w.client(p, mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	id := structured(t, res)["approval_id"]
	expires := time.Now().Add(1500 * time.Millisecond)
	p.TokenExpiresAt = expires
	cs = w.client(p, mcpserver.Revision, nil)
	calls := 0
	var last *mcp.CallToolResult
	for time.Now().Before(expires) {
		if calls++; calls > 3 {
			t.Fatalf("%d waits with %v left of the token", calls, time.Until(expires))
		}
		if last, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
			Arguments: map[string]any{"approval_id": id, "timeout_s": 30}}); err != nil || last.IsError {
			t.Fatalf("%v %+v", err, last)
		}
	}
	if late := time.Since(expires); late > 3*time.Second {
		t.Fatalf("the last answer came %v after the token", late)
	}
	out := structured(t, last)
	if out["status"] != "approval_pending" || out["approval_id"] != id || out["summary"] != nil {
		t.Fatalf("the answer after the token's end tells more than its caller sent: %v", out)
	}
}

// A wait that is held because its token is about to end takes one of the caller's places like any other wait.
func TestHeldWaitsAreCapped(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.MaxWaits = 1 })
	res, err := w.client(w.principal(), mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	id := structured(t, res)["approval_id"]
	// Three connections made with a good token; the token's last second begins with the calls.
	clients := make([]*mcp.ClientSession, 3)
	p := w.principal()
	p.TokenExpiresAt = time.Now().Add(900 * time.Millisecond)
	for i := range clients {
		clients[i] = w.client(p, mcpserver.Revision, nil)
	}
	got := make(chan string, len(clients))
	for _, cs := range clients {
		go func() {
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
				Arguments: map[string]any{"approval_id": id, "timeout_s": 30}})
			switch {
			case err != nil:
				got <- err.Error()
			case res.IsError:
				got <- structured(t, res)["problem"].(map[string]any)["code"].(string)
			default:
				got <- structured(t, res)["status"].(string)
			}
		}()
	}
	n := map[string]int{}
	for range clients {
		n[<-got]++
	}
	if n["approval_pending"] != 1 || n["rate_limited"] != 2 {
		t.Fatalf("held waits: %v", n)
	}
}

// countingCatalog counts catalog reads.
type countingCatalog struct {
	core.Catalog
	n atomic.Int32
}

func (c *countingCatalog) Ops(ctx context.Context, p core.Principal) ([]core.OpDef, error) {
	c.n.Add(1)
	return c.Catalog.Ops(ctx, p)
}

// TestOnlyToolRequestsReadTheCatalog: ping and notifications are answered without building the principal's tools;
// tools/list reads the catalog, and so does server/discover, whose instructions name the accounts.
func TestOnlyToolRequestsReadTheCatalog(t *testing.T) {
	var cat *countingCatalog
	w := newWorld(t, func(c *mcpserver.Config) { cat = &countingCatalog{Catalog: c.Catalog}; c.Catalog = cat })
	hdr := w.as(w.principal())
	note := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	if r := w.post(note, append(hdr, "Mcp-Protocol-Version", "2025-11-25")...); r.code >= 300 {
		t.Fatalf("notification: %d %s", r.code, r.body)
	}
	if r := w.post(`{"jsonrpc":"2.0","id":9,"method":"ping","params":{`+meta+`}}`, append(hdr, "Mcp-Method", "ping")...); r.code >= 500 {
		t.Fatalf("ping: %d %s", r.code, r.body)
	}
	if n := cat.n.Load(); n != 0 {
		t.Fatalf("%d catalog reads without a tool request", n)
	}
	discover := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + meta + `}}`
	if r := w.post(discover, append(hdr, "Mcp-Method", "server/discover")...); r.code != http.StatusOK ||
		!strings.Contains(string(r.body), `"tools"`) || !strings.Contains(string(r.body), "github@work-github") {
		t.Fatalf("discover: %d %s", r.code, r.body)
	}
	if n := cat.n.Load(); n != 1 {
		t.Fatalf("%d catalog reads for server/discover", n)
	}
	if r := w.list(hdr...); r.code != http.StatusOK {
		t.Fatalf("list: %d", r.code)
	}
	if n := cat.n.Load(); n != 2 {
		t.Fatalf("%d catalog reads after tools/list", n)
	}
}
