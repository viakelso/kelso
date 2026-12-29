package mcpshim

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The multi-profile server (34 kelso mcp with several profiles): one stdio server in front of one relay per
// profile. The relays here are raw JSON-RPC fakes, so a test controls pages, errors, notifications and timing.

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// fakeRelay is one profile's relay: it answers what a gateway's /mcp answers, on its own lines.
type fakeRelay struct {
	instructions string
	tools        []map[string]any
	pageSize     int // 0: one page
	// call answers tools/call with the tool's original name; nil answers {"content":[]}.
	call func(ctx context.Context, name string, args map[string]any) (map[string]any, *rpcErr)

	mu  sync.Mutex
	got []map[string]any
	out io.Writer
}

func tool(name, desc string) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": map[string]any{"type": "object"}}
}

func (f *fakeRelay) received(method string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, m := range f.got {
		if m["method"] == method {
			out = append(out, m)
		}
	}
	return out
}

func (f *fakeRelay) write(v any) {
	b, _ := json.Marshal(v)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, _ = f.out.Write(append(b, '\n'))
}

func (f *fakeRelay) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	f.mu.Lock()
	f.out = out
	f.mu.Unlock()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), MaxMessage)
	var wg sync.WaitGroup
	defer wg.Wait()
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			return err
		}
		f.mu.Lock()
		f.got = append(f.got, m)
		f.mu.Unlock()
		id, isReq := m["id"]
		method, _ := m["method"].(string)
		if !isReq || method == "" {
			continue
		}
		params, _ := m["params"].(map[string]any)
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, e := f.answer(ctx, method, params)
			if e != nil {
				f.write(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
				return
			}
			f.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": res})
		}()
	}
	return sc.Err()
}

func (f *fakeRelay) answer(ctx context.Context, method string, params map[string]any) (map[string]any, *rpcErr) {
	switch method {
	case "initialize":
		return map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{"tools": map[string]any{"listChanged": true}},
			"serverInfo": map[string]any{"name": "fake-gateway", "version": "1"}, "instructions": f.instructions}, nil
	case "tools/list":
		start := 0
		if c, ok := params["cursor"].(string); ok {
			_, _ = fmt.Sscanf(c, "page-%d", &start)
		}
		end := len(f.tools)
		if f.pageSize > 0 && start+f.pageSize < end {
			end = start + f.pageSize
		}
		res := map[string]any{"tools": f.tools[start:end]}
		if end < len(f.tools) {
			res["nextCursor"] = fmt.Sprintf("page-%d", end)
		}
		return res, nil
	case "tools/call":
		name, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		if f.call == nil {
			return map[string]any{"content": []any{}}, nil
		}
		return f.call(ctx, name, args)
	case "resources/read":
		return map[string]any{"contents": []any{map[string]any{"uri": params["uri"], "text": "file"}}}, nil
	}
	return nil, &rpcErr{Code: -32601, Message: "method not found: " + method}
}

// rawClient is the agent's side of the stdio server, line by line.
type rawClient struct {
	t     *testing.T
	w     io.Writer
	lines chan map[string]any
	other []map[string]any // messages that weren't the awaited response
}

func newRawClient(t *testing.T, w io.Writer, r io.Reader) *rawClient {
	c := &rawClient{t: t, w: w, lines: make(chan map[string]any, 64)}
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), MaxMessage)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("not JSON on stdout: %q", sc.Text())
				continue
			}
			c.lines <- m
		}
		close(c.lines)
	}()
	return c
}

func (c *rawClient) send(v any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	if _, err := c.w.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *rawClient) next() map[string]any {
	c.t.Helper()
	select {
	case m, ok := <-c.lines:
		if !ok {
			c.t.Fatal("stdout closed")
		}
		return m
	case <-time.After(10 * time.Second):
		c.t.Fatal("no message")
	}
	return nil
}

// call sends a request and returns its response.
func (c *rawClient) call(id any, method string, params any) map[string]any {
	c.t.Helper()
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	return c.await(id)
}

func (c *rawClient) await(id any) map[string]any {
	c.t.Helper()
	want, _ := json.Marshal(id)
	for {
		m := c.next()
		got, _ := json.Marshal(m["id"])
		if _, isReq := m["method"]; !isReq && string(got) == string(want) {
			return m
		}
		c.other = append(c.other, m)
	}
}

func resultOf(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	return r
}

// startMux runs a Mux over the relays and returns the agent's client and a stop function returning Run's error.
func startMux(t *testing.T, relays map[string]*fakeRelay, order []string, extra ...MuxProfile) (*rawClient, func() error) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var profiles []MuxProfile
	for _, name := range order {
		profiles = append(profiles, MuxProfile{Name: name, Serve: relays[name].serve})
	}
	profiles = append(profiles, extra...)
	m := &Mux{Profiles: profiles, Folder: "~/work/acme", Version: "test", In: inR, Out: outW, Log: io.Discard}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	done := make(chan error, 1)
	go func() {
		done <- m.Run(ctx)
		_ = outW.Close()
	}()
	c := newRawClient(t, inW, outR)
	return c, func() error {
		_ = inW.Close()
		defer cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("Run did not return")
		}
	}
}

func toolNames(t *testing.T, res map[string]any) []string {
	t.Helper()
	var out []string
	for _, x := range res["tools"].([]any) {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	return out
}

func TestMuxMergesToolsAndPrefixesOnlySharedNames(t *testing.T) {
	work := &fakeRelay{instructions: "work gateway text.", pageSize: 2, tools: []map[string]any{
		tool("kelso_session_info", "Session."), tool("kelso_approval_wait", "Wait."), tool("github_issue_get", "Get an issue."),
	}}
	home := &fakeRelay{instructions: "home gateway text.", tools: []map[string]any{
		tool("kelso_session_info", "Session."), tool("kelso_approval_wait", "Wait."), tool("jira_issue_get", "Get a Jira issue."),
	}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work, "home": home}, []string{"work", "home"})
	init := resultOf(t, c.call(1, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "agent", "version": "1"}}))
	ins, _ := init["instructions"].(string)
	for _, want := range []string{"kelso mcp: profiles work, home for folder ~/work/acme", "work_kelso_approval_wait",
		"Profile work: work gateway text.", "Profile home: home gateway text."} {
		if !strings.Contains(ins, want) {
			t.Fatalf("instructions lack %q:\n%s", want, ins)
		}
	}
	if init["protocolVersion"] != "2025-11-25" || init["serverInfo"].(map[string]any)["name"] != "kelso" {
		t.Fatalf("initialize %v", init)
	}
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	res := resultOf(t, c.call(2, "tools/list", map[string]any{}))
	want := []string{"work_kelso_session_info", "work_kelso_approval_wait", "github_issue_get",
		"home_kelso_session_info", "home_kelso_approval_wait", "jira_issue_get"}
	if got := toolNames(t, res); !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
	if _, ok := res["nextCursor"]; ok {
		t.Fatalf("merged list has a cursor: %v", res)
	}
	for _, x := range res["tools"].([]any) {
		tl := x.(map[string]any)
		desc := tl["description"].(string)
		meta, _ := tl["_meta"].(map[string]any)
		if !strings.HasPrefix(desc, "(profile work) ") && !strings.HasPrefix(desc, "(profile home) ") || meta[MetaProfile] == nil {
			t.Fatalf("tool %v", tl)
		}
	}
	// The work relay was asked for both of its pages.
	if n := len(work.received("tools/list")); n != 2 {
		t.Fatalf("work listed %d pages", n)
	}
	// Each relay got the client's notification once.
	if len(work.received("notifications/initialized")) != 1 || len(home.received("notifications/initialized")) != 1 {
		t.Fatal("notifications/initialized not relayed to both")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func TestMuxRoutesCallsAndNamesTheProfile(t *testing.T) {
	calls := map[string][]string{}
	var mu sync.Mutex
	relay := func(profile string) *fakeRelay {
		return &fakeRelay{tools: []map[string]any{tool("kelso_approval_wait", "Wait."), tool(profile+"_only", "x"), tool("shared_op", "y")},
			call: func(_ context.Context, name string, args map[string]any) (map[string]any, *rpcErr) {
				mu.Lock()
				calls[profile] = append(calls[profile], name)
				mu.Unlock()
				switch name {
				case "shared_op":
					return map[string]any{"content": []any{map[string]any{"type": "text",
						"text": "Held. Call kelso_approval_wait with approval_id ap_1; kelso_approval_waiter is another word."}},
						"structuredContent": map[string]any{"status": "approval_pending", "approval_id": "ap_1"}}, nil
				case profile + "_only":
					return map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": "denied by policy"}}}, nil
				}
				return nil, &rpcErr{Code: -32000, Message: "the gateway refused", Data: map[string]any{"code": "unavailable"}}
			}}
	}
	relays := map[string]*fakeRelay{"work": relay("work"), "home": relay("home")}
	c, stop := startMux(t, relays, []string{"work", "home"})
	resultOf(t, c.call(1, "tools/list", map[string]any{}))

	res := resultOf(t, c.call(2, "tools/call", map[string]any{"name": "home_shared_op", "arguments": map[string]any{}}))
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if text != "Held. Call home_kelso_approval_wait with approval_id ap_1; kelso_approval_waiter is another word." {
		t.Fatalf("text %q", text)
	}
	if sc := res["structuredContent"].(map[string]any); sc["profile"] != "home" || sc["approval_id"] != "ap_1" {
		t.Fatalf("structured %v", sc)
	}
	if meta, _ := res["_meta"].(map[string]any); meta[MetaProfile] != "home" {
		t.Fatalf("meta %v", res["_meta"])
	}
	res = resultOf(t, c.call(3, "tools/call", map[string]any{"name": "work_only", "arguments": map[string]any{}}))
	if text := res["content"].([]any)[0].(map[string]any)["text"]; res["isError"] != true || text != "profile work: denied by policy" {
		t.Fatalf("tool error %v", res)
	}
	e := c.call(4, "tools/call", map[string]any{"name": "work_kelso_approval_wait", "arguments": map[string]any{}})
	ee, _ := e["error"].(map[string]any)
	if ee["message"] != "profile work: the gateway refused" || ee["data"].(map[string]any)["profile"] != "work" ||
		ee["data"].(map[string]any)["code"] != "unavailable" {
		t.Fatalf("rpc error %v", e)
	}
	e = c.call(5, "tools/call", map[string]any{"name": "nope", "arguments": map[string]any{}})
	if ee, _ := e["error"].(map[string]any); ee == nil || !strings.Contains(ee["message"].(string), "unknown tool nope") {
		t.Fatalf("unknown tool %v", e)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(calls["home"], []string{"shared_op"}) || !slices.Equal(calls["work"], []string{"work_only", "kelso_approval_wait"}) {
		t.Fatalf("calls %v", calls)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// A call before any tools/list lists first, so the names are known.
func TestMuxCallBeforeListAndPing(t *testing.T) {
	work := &fakeRelay{tools: []map[string]any{tool("a", "")}, call: func(context.Context, string, map[string]any) (map[string]any, *rpcErr) {
		return map[string]any{"content": []any{}, "structuredContent": map[string]any{"profile": "gateway's own"}}, nil
	}}
	home := &fakeRelay{tools: []map[string]any{tool("b", "")}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work, "home": home}, []string{"work", "home"})
	res := resultOf(t, c.call("x", "tools/call", map[string]any{"name": "a"}))
	if sc := res["structuredContent"].(map[string]any); sc["profile"] != "gateway's own" {
		t.Fatalf("a result's own profile key was replaced: %v", sc)
	}
	if r := c.call(9, "ping", map[string]any{}); r["result"] == nil {
		t.Fatalf("ping %v", r)
	}
	if len(work.received("ping"))+len(home.received("ping")) != 0 {
		t.Fatal("ping went to a relay")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// A profile that couldn't start is named with its fix; the others are served.
func TestMuxServesTheProfilesThatStarted(t *testing.T) {
	work := &fakeRelay{instructions: "work.", tools: []map[string]any{tool("kelso_session_info", "")}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work}, []string{"work"},
		MuxProfile{Name: "home", Err: errors.New("not signed in"), Fix: "kelso login --profile home"})
	init := resultOf(t, c.call(1, "initialize", map[string]any{"protocolVersion": "2025-11-25"}))
	ins := init["instructions"].(string)
	if !strings.Contains(ins, "Profile home is unavailable: not signed in; to fix: kelso login --profile home.") {
		t.Fatalf("instructions %q", ins)
	}
	// Its only relay's names need no prefix.
	if got := toolNames(t, resultOf(t, c.call(2, "tools/list", map[string]any{}))); !slices.Equal(got, []string{"kelso_session_info"}) {
		t.Fatalf("tools %v", got)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// File handles go back to the profile whose result named them; cancellations go to the profile the request went to.
func TestMuxRoutesResourcesAndCancellations(t *testing.T) {
	release := make(chan struct{})
	work := &fakeRelay{tools: []map[string]any{tool("download", ""), tool("slow", "")},
		call: func(ctx context.Context, name string, _ map[string]any) (map[string]any, *rpcErr) {
			if name == "slow" {
				select {
				case <-release:
				case <-ctx.Done():
				}
				return map[string]any{"content": []any{}}, nil
			}
			return map[string]any{"content": []any{map[string]any{"type": "resource_link", "uri": "kelso-file:fh_work1", "name": "f"}}}, nil
		}}
	home := &fakeRelay{tools: []map[string]any{tool("other", "")}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work, "home": home}, []string{"work", "home"})
	resultOf(t, c.call(1, "tools/list", map[string]any{}))
	resultOf(t, c.call(2, "tools/call", map[string]any{"name": "download"}))
	res := resultOf(t, c.call(3, "resources/read", map[string]any{"uri": "kelso-file:fh_work1"}))
	if len(res["contents"].([]any)) != 1 || len(work.received("resources/read")) != 1 || len(home.received("resources/read")) != 0 {
		t.Fatalf("read %v", res)
	}
	if e := c.call(4, "resources/read", map[string]any{"uri": "kelso-file:fh_unknown"}); e["error"] == nil {
		t.Fatalf("unknown handle %v", e)
	}
	// Text from another profile that names the handle doesn't take it over: only a resource_link or an embedded
	// resource names a handle, and the first one keeps it.
	home.call = func(context.Context, string, map[string]any) (map[string]any, *rpcErr) {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": "see kelso-file:fh_work1 and kelso-file:fh_text"}},
			"structuredContent": map[string]any{"data": "kelso-file:fh_work1"}}, nil
	}
	resultOf(t, c.call(40, "tools/call", map[string]any{"name": "other"}))
	resultOf(t, c.call(41, "resources/read", map[string]any{"uri": "kelso-file:fh_work1"}))
	if len(work.received("resources/read")) != 2 || len(home.received("resources/read")) != 0 {
		t.Fatalf("the handle moved to home")
	}
	if e := c.call(42, "resources/read", map[string]any{"uri": "kelso-file:fh_text"}); e["error"] == nil {
		t.Fatalf("a handle named in text %v", e)
	}

	c.send(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "slow"}})
	deadline := time.Now().Add(5 * time.Second)
	for len(work.received("tools/call")) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	calls := work.received("tools/call")
	if len(calls) != 2 {
		t.Fatalf("slow call not sent: %v", calls)
	}
	internal := calls[1]["id"]
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": 5}})
	for len(work.received("notifications/cancelled")) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := work.received("notifications/cancelled")
	if len(got) != 1 || got[0]["params"].(map[string]any)["requestId"] != internal || len(home.received("notifications/cancelled")) != 0 {
		t.Fatalf("cancelled %v (internal id %v)", got, internal)
	}
	close(release)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// Notifications from a relay reach the agent; a list change makes the next call list again.
func TestMuxRelaysNotifications(t *testing.T) {
	work := &fakeRelay{tools: []map[string]any{tool("a", "")}}
	home := &fakeRelay{tools: []map[string]any{tool("b", "")}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work, "home": home}, []string{"work", "home"})
	resultOf(t, c.call(1, "tools/list", map[string]any{}))
	home.tools = append(home.tools, tool("a", ""))
	home.write(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
	m := c.next()
	if m["method"] != "notifications/tools/list_changed" {
		t.Fatalf("notification %v", m)
	}
	if got := toolNames(t, resultOf(t, c.call(2, "tools/list", map[string]any{}))); !slices.Equal(got, []string{"work_a", "b", "home_a"}) {
		t.Fatalf("tools after the change %v", got)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// A method the mux doesn't know reaches no gateway; logging/setLevel reaches every one.
func TestMuxRefusesUnknownMethods(t *testing.T) {
	work := &fakeRelay{tools: []map[string]any{tool("a", "")}}
	home := &fakeRelay{tools: []map[string]any{tool("b", "")}}
	c, stop := startMux(t, map[string]*fakeRelay{"work": work, "home": home}, []string{"work", "home"})
	e := c.call(1, "tasks/cancel", map[string]any{"taskId": "t1"})
	if errObj, _ := e["error"].(map[string]any); errObj == nil || errObj["code"] != float64(-32601) {
		t.Fatalf("unknown method: %v", e)
	}
	if len(work.received("tasks/cancel")) != 0 || len(home.received("tasks/cancel")) != 0 {
		t.Fatal("an unknown method reached a gateway")
	}
	c.call(2, "logging/setLevel", map[string]any{"level": "info"})
	if len(work.received("logging/setLevel")) != 1 || len(home.received("logging/setLevel")) != 1 {
		t.Fatal("logging/setLevel not sent to every profile")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func TestExposedNames(t *testing.T) {
	long := strings.Repeat("x", 60)
	got := exposedNames([]string{"work", "work_a"}, map[string][]string{
		"work":   {"a", "b", long},
		"work_a": {"a", long, "c"},
	})
	if got["work"]["b"] != "b" || got["work_a"]["c"] != "c" {
		t.Fatalf("unique names changed: %v", got)
	}
	// work's "a" would be work_a, which is a profile's prefix but not a tool: fine. Both long names are cut to 64
	// characters, end with a hash, and differ.
	if got["work"]["a"] != "work_a" || got["work_a"]["a"] != "work_a_a" {
		t.Fatalf("shared a: %v", got)
	}
	lw, la := got["work"][long], got["work_a"][long]
	if len(lw) != 64 || len(la) != 64 || lw == la || !strings.HasPrefix(lw, "work_xxx") {
		t.Fatalf("long names %q %q", lw, la)
	}
	// A disambiguated name that is another tool's name takes another separator.
	got = exposedNames([]string{"p", "q"}, map[string][]string{"p": {"x", "p_x"}, "q": {"x"}})
	if got["p"]["x"] != "p__x" || got["p"]["p_x"] != "p_x" || got["q"]["x"] != "q_x" {
		t.Fatalf("collision: %v", got)
	}
	// A served profile's prefix is reserved: a tool named like another profile's tool never takes that name, so an
	// exposed name keeps its profile across list changes.
	got = exposedNames([]string{"work", "home"}, map[string][]string{"work": {"home_x"}, "home": {"y"}})
	if got["work"]["home_x"] != "work_home_x" || got["home"]["y"] != "y" {
		t.Fatalf("reserved prefix: %v", got)
	}
	// Profiles a and a_b: every exposed name belongs to the longest profile whose <profile>_ begins it, so a name
	// can't pass from one to the other as their lists change.
	// A profile name near the limit still gets a name for each tool.
	longP := strings.Repeat("p", 60)
	got = exposedNames([]string{longP, "q"}, map[string][]string{longP: {"x"}, "q": {"x"}})
	if e := got[longP]["x"]; e == "" || len(e) > 64 || e == got["q"]["x"] {
		t.Fatalf("long profile: %v", got)
	}
	order := []string{"a", "a_b"}
	got = exposedNames(order, map[string][]string{"a": {"b_x", "x", "a_b_y"}, "a_b": {"b_x", "x"}})
	for p, m := range got {
		for n, e := range m {
			owner := ""
			for _, q := range order {
				if strings.HasPrefix(e, q+"_") && len(q) > len(owner) {
					owner = q
				}
			}
			if owner != p {
				t.Errorf("%s's %s is %s, which reads as %q's", p, n, e, owner)
			}
		}
	}
}
