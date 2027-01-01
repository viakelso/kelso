package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

func decode(t testing.TB, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	return m
}

// enumArg is an account argument's schema with the enum refs.
func enumArg(refs []string) map[string]any {
	enum := make([]any, len(refs))
	for i, r := range refs {
		enum[i] = r
	}
	return map[string]any{"type": "string", "enum": enum}
}

func TestInputSchema(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		connArg  string
		conns    []string
		want     string // JSON, compared structurally; "" means an error
	}{
		{"absent", ``, "", nil, `{"type":"object"}`},
		{"null", `null`, "", nil, `{"type":"object"}`},
		{"untyped", `{"properties":{"a":{"type":"string"}}}`, "", nil, `{"type":"object","properties":{"a":{"type":"string"}}}`},
		{"not an object type", `{"type":"array"}`, "", nil, ""},
		{"not an object", `[1]`, "", nil, ""},
		{"trailing data", `{"type":"object"} {}`, "", nil, ""},
		{"headers dropped", `{"type":"object","properties":{"repo":{"type":"string","x-mcp-header":"Repo"}}}`, "", nil,
			`{"type":"object","properties":{"repo":{"type":"string"}}}`},
		{"account added", `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, "account", []string{"x", "y"},
			`{"type":"object","properties":{"a":{"type":"string"},"account":{"type":"string","enum":["x","y"]}},` +
				`"required":["a","account"]}`},
		{"a property named required stays", `{"type":"object","properties":{"required":{"type":"boolean"}},"required":["required"]}`,
			"", nil, `{"type":"object","properties":{"required":{"type":"boolean"}},"required":["required"]}`},
		{"big numbers kept", `{"type":"object","properties":{"n":{"type":"integer","maximum":18446744073709551615}}}`, "", nil,
			`{"type":"object","properties":{"n":{"type":"integer","maximum":18446744073709551615}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := inputSchema(json.RawMessage(tc.in), tc.connArg, enumArg(tc.conns), true)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("want an error, got %s", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(tc.want, "18446744073709551615") {
				if !reflect.DeepEqual(decode(t, got), decode(t, []byte(tc.want))) {
					t.Fatalf("got %s\nwant %s", got, tc.want)
				}
			} else if !strings.Contains(string(got), "18446744073709551615") {
				t.Fatalf("number rewritten: %s", got)
			}
		})
	}
}

func TestOutputSchema(t *testing.T) {
	data := func(raw string) map[string]any {
		t.Helper()
		out, err := outputSchema(json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		m := decode(t, out)
		if m["type"] != "object" || !reflect.DeepEqual(m["required"], []any{"status"}) {
			t.Fatalf("wrapper %s", out)
		}
		return m["properties"].(map[string]any)["data"].(map[string]any)
	}
	got := data(`{"type":"object","required":["a"],"additionalProperties":false,"properties":{"a":{"type":"object",` +
		`"required":["b"],"properties":{"b":{"type":"string","enum":["x"],"pattern":"^x$","maxLength":1,` +
		`"description":"B\u202e\nnext"},"n":{"type":"integer","minimum":3,"const":4},"l":{"type":["array","null"],` +
		`"items":{"type":"boolean"},"minItems":1},"o":{"oneOf":[{"type":"string","format":"email"},{"type":"integer"}]}}},` +
		`"required":{"type":"string","format":"date-time"}}}`)
	want := decode(t, []byte(`{"type":["object","string"],"properties":{"a":{"type":["object","string"],"properties":{`+
		`"b":{"type":"string","description":"B next"},"n":{"type":["integer","string"]},`+
		`"l":{"type":["array","null","string"],"items":{"type":["boolean","string"]}},`+
		`"o":{"anyOf":[{"type":"string"},{"type":["integer","string"]}]}}},"required":{"type":"string"}}}`))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	// Both oneOf and anyOf: each stays a disjunction.
	if d := data(`{"anyOf":[{"type":"string"}],"oneOf":[{"type":"integer"}]}`); d["anyOf"] != nil || len(d["allOf"].([]any)) != 2 {
		t.Fatalf("oneOf with anyOf: %v", d)
	}
	for _, ref := range []string{`{"$ref":"#/$defs/x","$defs":{"x":{"type":"string"}}}`, `{"items":{"$ref":"#"}}`,
		`{"properties":{"a":{"$anchor":"a"}}}`} {
		if d := data(ref); len(d) != 0 {
			t.Fatalf("%s embedded as %v", ref, d)
		}
	}
	// $ref inside instance data is data, not a reference.
	if d := data(`{"type":"string","default":{"$ref":"x"}}`); d["type"] != "string" {
		t.Fatalf("default data treated as a reference: %v", d)
	}
	if d := data(``); len(d) != 0 {
		t.Fatalf("absent: %v", d)
	}
	if _, err := outputSchema(json.RawMessage(`{"type":`)); err == nil {
		t.Fatal("malformed accepted")
	}
}

func TestPeek(t *testing.T) {
	for in, want := range map[string]peeked{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`: {method: "tools/call", tool: "x"},
		`{"method":"tools/list","params":[1]}`:                                 {method: "tools/list"},
		` {"method":"tools/list"} `:                                            {method: "tools/list"},
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`:               {method: "notifications/initialized"},
		`{"method":"tools/call","params":{}}`:                                  {method: "tools/call"},
		`{}`:                                                                   {},
		// Keys match exactly, as in the protocol layer's decoder.
		`{"method":"tools/call","params":{"name":"a","NAME":"b"}}`: {method: "tools/call", tool: "a"},
		`{"METHOD":"tools/call","method":"tools/list"}`:            {method: "tools/list"},
	} {
		if got, err := peek([]byte(in)); err != nil || got != want {
			t.Errorf("peek(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	// Fail closed: whatever the boundary can't read as exactly one message is refused, never passed on unchecked.
	for _, in := range []string{
		` [{"method":"tools/call"}]`, `not json`, `{"method":"x",}`, ``, `"x"`, `null`,
		`{"method":"tools/call","params":{"name":"x"}} x`, // trailing data: the protocol layer reads the first value
		`{"method":"tools/call","params":{"name":"x"}}{"method":"tools/list"}`,
		`{"method":"tools/call","method":"tools/list"}`,
		`{"method":"tools/call","params":{"name":"a","name":"b"}}`,
		`{"method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}`,
		`{"method":"tools/call","params":{"name":7}}`, `{"method":"tools/call","params":[]}`,
		`{"method":"tools/call"}`, `{"method":1}`,
	} {
		if got, err := peek([]byte(in)); err == nil || kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("peek(%q) = %+v, %v; want a refusal", in, got, err)
		}
	}
}

func TestObjectArgs(t *testing.T) {
	for in, ok := range map[string]bool{``: true, `null`: true, `{}`: true, `{"a":1,"a":2}`: true, `[]`: false,
		`"x"`: false, `{`: false, `1`: false} {
		m, err := objectArgs(json.RawMessage(in))
		if (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
		if err == nil && m == nil {
			t.Errorf("%q: nil map", in)
		}
		if err != nil && kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%q: code %s", in, kelso.CodeOf(err))
		}
	}
}

// A refused call's text says whose limit it was, in the problem and in the line; one whose rule was kept to the log, or
// that no known limit refused, says neither.
func TestALimitNamesItsLayer(t *testing.T) {
	for layer, want := range map[kelso.Layer]string{
		kelso.LayerKelso: "fixed rule of kelso", kelso.LayerBroker: "only the broker's operator can widen it",
		kelso.LayerOperator: "the gateway's operator", kelso.LayerAuthorization: "the access this agent was given",
		kelso.LayerConnection: "the connection's owner set this", kelso.LayerWorkspace: "an admin can change them", kelso.LayerProtection: "one of kelso's protections",
	} {
		p := problemOf(&kelso.Error{Code: problem.PolicyDenied, Detail: "r1", Rule: "r1", Layer: layer})
		if p.DecidedBy == nil || p.DecidedBy.Layer != string(layer) || p.DecidedBy.Rule != "r1" || *p.Detail != "r1" || !strings.Contains(line(p), want) {
			t.Errorf("%s: %+v %q", layer, p.DecidedBy, line(p))
		}
	}
	p := problemOf(&kelso.Error{Code: problem.BrokerRefused, Detail: "ceiling_denied", Refusal: "ceiling_denied"})
	if p.DecidedBy == nil || p.DecidedBy.Layer != "broker" || !strings.Contains(line(p), "only the broker's operator can widen it") {
		t.Errorf("ceiling: %+v %q", p.DecidedBy, line(p))
	}
	for want, e := range map[string]*kelso.Error{
		"Ask the user.":              {Code: problem.PolicyDenied, Layer: kelso.LayerConnection, Caller: true},
		"a new work session":         {Code: problem.TaintDenied, Detail: "taint.opaque_write", Rule: "taint.opaque_write", Layer: kelso.LayerProtection},
		"Write the path without":     {Code: problem.PolicyDenied, Detail: "hard.http_path", Rule: "hard.http_path"},
		"The connection is disabled": {Code: problem.SourceForbidden, Detail: "connection disabled"},
	} {
		if l := line(problemOf(e)); !strings.Contains(l, want) || strings.Contains(l, "The service refused") || strings.Contains(l, "you set") {
			t.Errorf("%q, want %q", l, want)
		}
	}
	for name, e := range map[string]*kelso.Error{
		"hidden rule":   {Code: problem.PolicyDenied, Rule: "r1", Layer: kelso.LayerBroker},
		"no limit":      {Code: problem.BrokerRefused, Detail: "grant_expired", Refusal: "grant_expired"},
		"not visible":   {Code: problem.NotFound, Detail: "op"},
		"unknown layer": {Code: problem.PolicyDenied, Layer: "later"},
	} {
		if p := problemOf(e); p.DecidedBy != nil || strings.Contains(line(p), "operator can widen") {
			t.Errorf("%s: %+v %q", name, p.DecidedBy, line(p))
		}
	}
}

// TestEveryCodeHasALine: each registered code renders a one-line text without the detail's value beyond what the
// problem carries, and internal errors carry no detail.
func TestEveryCodeHasALine(t *testing.T) {
	for _, code := range problem.Codes() {
		p := problemOf(&kelso.Error{Code: code, Detail: "d", Call: "call_x", RetryAfter: 1500 * time.Millisecond})
		l := line(p)
		if l == "" || strings.Contains(l, "\n") || !strings.HasSuffix(l, ".") {
			t.Errorf("%s: %q", code, l)
		}
		if code == problem.Internal && (p.Detail != nil || strings.Contains(l, "(d)")) {
			t.Errorf("internal carries detail: %+v %q", p, l)
		}
		if p.RetryAfter == nil || *p.RetryAfter != 2 {
			t.Errorf("%s: retry_after %v", code, p.RetryAfter)
		}
	}
	// A service's refusal says why when the connector knew the code.
	sf := line(problemOf(&kelso.Error{Code: problem.SourceForbidden, Detail: "missing_scope (needed: reactions:read)"}))
	if !strings.Contains(sf, "(missing_scope (needed: reactions:read))") {
		t.Errorf("source_forbidden line %q, want the service's code", sf)
	}
	// An agent is told not to repeat what isn't permitted, and what to tell the user.
	np := problemOf(&kelso.Error{Code: problem.UseNotPermitted, Detail: "who can change it", Refusal: "use_not_permitted", Reason: "app_not_verified"})
	if l := line(np); !strings.Contains(l, "(who can change it). Don't retry; tell the user.") || deref(np.Reason) != "app_not_verified" {
		t.Errorf("use_not_permitted: %q, reason %q", l, deref(np.Reason))
	}
	// Once the service may have the request, no code's text just invites another try.
	for _, code := range []problem.Code{problem.Internal, problem.Transient, problem.RateLimited, problem.BrokerUnavailable} {
		p := problemOf(&kelso.Error{Code: code, RetryAfter: 2 * time.Second, Reached: kelso.ReachedUnknown})
		if l := line(p); deref(p.ReachedService) != "unknown" || !strings.Contains(l, "if it was a write, check its effect before calling again") {
			t.Errorf("%s: %v %q", code, p.ReachedService, l)
		}
		p = problemOf(&kelso.Error{Code: code, RetryAfter: 2 * time.Second, Reached: kelso.ReachedNo})
		if l := line(p); deref(p.ReachedService) != "no" || !strings.HasSuffix(l, ". Retry in 2 s.") {
			t.Errorf("%s: %v %q", code, p.ReachedService, l)
		}
	}
	// Nor does any other: an upload whose note the service then refused is done, and "call again" would upload it twice.
	for _, code := range problem.Codes() {
		for _, detail := range []string{"", "d"} {
			p := problemOf(&kelso.Error{Code: code, Detail: detail, Refusal: detail, Call: "call_x", Reached: kelso.ReachedUnknown})
			l := line(p)
			warn, again := strings.Index(l, "heck its effect before"), strings.Index(l, "all again.")
			if warn < 0 || strings.Count(l, "heck its effect before") != 1 {
				t.Errorf("%s: %q doesn't say once to check first", code, l)
			}
			if code == problem.InvalidInput && again < warn {
				t.Errorf("%s: %q invites another call before it warns", code, l)
			}
			p = problemOf(&kelso.Error{Code: code, Detail: detail, Reached: kelso.ReachedNo})
			if l := line(p); code != problem.UnknownOutcome && strings.Contains(l, "heck its effect") {
				t.Errorf("%s: %q warns of a call that was never sent", code, l)
			}
		}
	}
	// Only a refused token can pass later; a call or an approval that ended with the same code is over.
	if p := problemOf(kelso.New(problem.UserDisabled, "")); p.CanPass == nil || !*p.CanPass {
		t.Errorf("a disabled user's token: can_pass %v", p.CanPass)
	}
	if p := problemOf(&kelso.Error{Code: problem.UserUnknown, History: "hst_a"}); p.History == nil || *p.History != "hst_a" ||
		p.CanPass == nil || *p.CanPass {
		t.Errorf("a removed user's token: %+v", p)
	}
	for _, e := range []kelso.Error{{Call: "call_x"}, {Approval: "apr_x"}} {
		e.Code = problem.UserDisabled
		if p := problemOf(&e); p.CanPass != nil {
			t.Errorf("%+v says it can pass", e)
		}
	}
	secret := canary.New("cause")
	p := problemOf(kelso.Wrap(problem.Internal, &json.SyntaxError{}, secret))
	b, _ := json.Marshal(p)
	if strings.Contains(string(b)+line(p), canary.Marker) {
		t.Fatal("internal detail rendered")
	}
	if p := problemOf(context.Canceled); p.Code != string(problem.Internal) {
		t.Fatalf("plain error: %+v", p)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter[netip.Addr](RateLimit{Burst: 2, Every: time.Second})
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	now := time.Unix(0, 0)
	for i, want := range []bool{true, true, false} {
		if got, _ := l.allow(a, now); got != want {
			t.Fatalf("take %d: %v", i, got)
		}
	}
	if _, wait := l.allow(a, now); wait != time.Second {
		t.Fatalf("wait %v", wait)
	}
	if ok, _ := l.allow(b, now); !ok {
		t.Fatal("addresses share a bucket")
	}
	if ok, _ := l.allow(a, now.Add(time.Second)); !ok {
		t.Fatal("no refill")
	}
	if ok, _ := l.allow(a, now.Add(time.Second)); ok {
		t.Fatal("refilled too much")
	}
	small := newLimiter[netip.Addr](RateLimit{Burst: 1, Every: time.Hour})
	for i := range maxLimiterKeys + 10 {
		small.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), now.Add(time.Duration(i)))
	}
	if len(small.keys) > maxLimiterKeys {
		t.Fatalf("%d keys", len(small.keys))
	}
}

// TestAddrKey: IPv6 addresses in one /64 share a bucket; IPv4 and IPv4-mapped addresses are one each.
func TestAddrKey(t *testing.T) {
	k := func(s string) netip.Addr { return core.AddrGroup(netip.MustParseAddr(s)) }
	if k("2001:db8::1") != k("2001:db8::ffff:1") || k("2001:db8::1") == k("2001:db8:0:1::1") {
		t.Fatal("IPv6 /64")
	}
	if k("::ffff:192.0.2.1") != k("192.0.2.1") || k("192.0.2.1") == k("192.0.2.2") {
		t.Fatal("IPv4")
	}
}

func TestGauge(t *testing.T) {
	g := newGauge[string](2)
	r1, ok1 := g.acquire("a")
	_, ok2 := g.acquire("a")
	_, ok3 := g.acquire("a")
	_, okB := g.acquire("b")
	if !ok1 || !ok2 || ok3 || !okB {
		t.Fatal("cap")
	}
	r1()
	r1() // idempotent
	if _, ok := g.acquire("a"); !ok {
		t.Fatal("release")
	}
	if _, ok := g.acquire("a"); ok {
		t.Fatal("double release freed two slots")
	}
}

func TestCleanText(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"  Get  a\nrepo\t", 100, "Get a repo"},
		{"evil\u202eoverride\u200b\x00\u2066x", 100, "eviloverridex"},
		{"\xff bad utf8", 100, "bad utf8"},
		{"\ue000private", 100, "private"},
		{"xxxxx", 3, "xxx…"},
		{"xxx", 3, "xxx"},
	} {
		if got := cleanText(tc.in, tc.max); got != tc.want {
			t.Errorf("cleanText(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}

func TestOpToolNameProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		id := rapid.StringMatching(`[a-z][a-z0-9]{0,8}(\.[a-z][a-z0-9_]{0,8}){1,4}`).Draw(t, "id")
		v := rapid.IntRange(1, 99).Draw(t, "version")
		latest := rapid.Bool().Draw(t, "latest")
		n := OpToolName(id, v, latest)
		if !toolName.MatchString(n) {
			t.Fatalf("%s@%d → %q", id, v, n)
		}
		want := strings.ReplaceAll(id, ".", "_")
		if !latest {
			want += "_v" + itoa(v)
		}
		if n != want || strings.Contains(n, ".") {
			t.Fatalf("%s@%d latest=%v → %q, want %q", id, v, latest, n, want)
		}
		if !latest && OpToolName(id, v, true) == n {
			t.Fatalf("older version shares the name %q", n)
		}
	})
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// addable reports whether the protocol layer accepts a tool with these schemas (it panics on what it rejects).
func addable(in, out json.RawMessage) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	s.AddTool(&mcp.Tool{Name: "t", InputSchema: in, OutputSchema: out}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	return true
}

// FuzzSchemas: whatever a connector's schemas contain, the tool schemas are objects the protocol layer accepts, or
// the op is skipped with an error; nothing panics.
func FuzzSchemas(f *testing.F) {
	for _, s := range []string{``, `{}`, `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}`,
		`{"type":"object","properties":{"a":{"x-mcp-header":{"x":1}}}}`, `{"$ref":"#"}`, `{"type":["object","null"]}`,
		`{"required":"x","properties":[]}`, `[]`, `null`, `{"type":"object","properties":{"connection":{}}}`} {
		f.Add([]byte(s), "connection")
		f.Add([]byte(s), "")
	}
	f.Fuzz(func(t *testing.T, raw []byte, connArg string) {
		in, err := inputSchema(raw, connArg, enumArg([]string{"a", "b"}), true)
		if err == nil {
			m := decode(t, in)
			if m["type"] != "object" {
				t.Fatalf("input schema %s", in)
			}
			if !addable(in, nil) {
				t.Fatalf("the protocol layer refuses input schema %s", in)
			}
		}
		out, err := outputSchema(raw)
		if err == nil {
			if decode(t, out)["type"] != "object" || !addable(json.RawMessage(`{"type":"object"}`), out) {
				t.Fatalf("output schema %s", out)
			}
		}
	})
}

func FuzzPeek(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`))
	f.Add([]byte(`[`))
	f.Add([]byte("\xff{"))
	f.Add([]byte(`{"method":"tools/call","params":{"name":"x"}} x`))
	f.Add([]byte(`{"method":"tools/call","params":{"name":"a","name":"b"}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"me\u0074hod":"tools/call","params":{"n\u0061me":"x"}}`))
	// What the boundary accepts, the protocol layer reads the same way: the same method (the tool name is checked
	// again inside the handler).
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := peek(b)
		_, _ = objectArgs(b)
		if err != nil {
			return
		}
		msg, derr := jsonrpc.DecodeMessage(b)
		if derr != nil {
			return
		}
		if req, ok := msg.(*jsonrpc.Request); ok && req.Method != p.method {
			t.Fatalf("boundary read %q, protocol layer %q: %q", p.method, req.Method, b)
		}
	})
}

// TestGuardChecksScopes: whatever reached a handler, a principal without the tool's scopes gets insufficient_scope
// and the handler doesn't run (the boundary check is not the only one).
func TestGuardChecksScopes(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	sess := &session{s: s, p: core.Principal{Scopes: []string{core.ScopeOpsRead}}}
	ran := false
	h := sess.guard("w", []string{core.ScopeOpsWrite}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ran = true
		return &mcp.CallToolResult{}, nil
	})
	res, err := h(t.Context(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "w"}})
	if err != nil || ran || !res.IsError || !strings.Contains(string(res.StructuredContent.(json.RawMessage)), "insufficient_scope") {
		t.Fatalf("ran=%v %v %+v", ran, err, res)
	}
}

// TestGuardLogsNoPanicValue: a handler panic is an internal error result, and the log names its type, not its
// value (which may hold arguments).
func TestGuardLogsNoPanicValue(t *testing.T) {
	var logs strings.Builder
	s := &Server{cfg: Config{Log: slog.New(slog.NewTextHandler(&logs, nil))}}
	sess := &session{s: s}
	secret := canary.New("panic")
	h := sess.guard("p", nil, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		panic(secret)
	})
	res, err := h(t.Context(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "p"}})
	if err != nil || !res.IsError || !strings.Contains(logs.String(), "panic_type=string") {
		t.Fatalf("%v %+v %s", err, res, logs.String())
	}
	b, _ := json.Marshal(res)
	if strings.Contains(logs.String()+string(b), canary.Marker) {
		t.Fatal("panic value logged or returned")
	}
}

// A call tool says that nothing was sent only until the pipeline has the call. After that the agent is told to look
// before it calls again, also where the gateway's own code failed.
func TestCallToolSaysWhetherTheServiceWasReached(t *testing.T) {
	sess := &session{s: &Server{cfg: Config{Log: slog.New(slog.DiscardHandler), Clock: fakes.NewClock(time.Now())}}}
	broken := pipeline.CallResponse{Call: "call_1", Status: pipeline.StatusOK, Output: json.RawMessage(`{`)}
	for _, c := range []struct {
		name, tool string
		h          func(context.Context) *mcp.CallToolResult
		want       any
	}{
		{"refused before", ToolOpWrite, func(ctx context.Context) *mcp.CallToolResult { return sess.errorResult(ctx, errors.New("x")) }, "no"},
		{"failed before", "github_issue_create", func(context.Context) *mcp.CallToolResult { panic("x") }, "no"},
		{"failed after", ToolHTTP, func(ctx context.Context) *mcp.CallToolResult { handOver(ctx); panic("x") }, "unknown"},
		{"result can't be shown", ToolMCPCall, func(ctx context.Context) *mcp.CallToolResult { return sess.callResult(ctx, broken, false, nil) }, "unknown"},
		{"approved result can't be shown", ToolApprovalWait, func(ctx context.Context) *mcp.CallToolResult { return sess.callResult(ctx, broken, false, nil) }, "unknown"},
		{"no call", ToolApprovalWait, func(ctx context.Context) *mcp.CallToolResult { return sess.errorResult(ctx, errors.New("x")) }, nil},
	} {
		h := sess.guard(c.tool, nil, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return c.h(ctx), nil })
		res, err := h(t.Context(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: c.tool}})
		if err != nil || !res.IsError {
			t.Fatalf("%s: %v %+v", c.name, err, res)
		}
		var sc struct{ Problem map[string]any }
		if err := json.Unmarshal(res.StructuredContent.(json.RawMessage), &sc); err != nil {
			t.Fatal(err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if sc.Problem["reached_service"] != c.want || strings.Contains(text, checkFirst) != (c.want == "unknown") {
			t.Errorf("%s: %v, %q; want %v", c.name, sc.Problem["reached_service"], text, c.want)
		}
	}
}

// TestInstallSkipsARejectedTool: a tool the protocol layer refuses is left out and logged; the others stay.
func TestInstallSkipsARejectedTool(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	sess := &session{s: s, srv: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)}
	h := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	}
	set := &toolSet{entries: map[string]*entry{
		"good": {tool: &mcp.Tool{Name: "good", InputSchema: json.RawMessage(`{"type":"object"}`)}, handler: h},
		"bad":  {tool: &mcp.Tool{Name: "bad", InputSchema: json.RawMessage(`{"type":"string"}`)}, handler: h},
	}}
	sess.install(t.Context(), set, nil)
	if _, ok := set.entries["bad"]; ok {
		t.Fatal("rejected tool kept")
	}
	if _, ok := set.entries["good"]; !ok {
		t.Fatal("good tool lost")
	}
}

// TestAnnotations: a critical op is destructive for the client whatever its effects; connector text is cleaned.
func TestAnnotations(t *testing.T) {
	op := func(kind string, effects ...string) core.OpDef {
		return core.OpDef{Op: core.OpRef{ID: "x.y", Version: 1, Kind: kind, Effects: effects},
			Title: "Pay\u202e now\nplease"}
	}
	for _, tc := range []struct {
		def         core.OpDef
		destructive bool
	}{
		{op("write", "money"), true},
		{op("write", "security"), true},
		{op("write", "destructive"), true},
		{op("write", "notify"), false},
	} {
		a := annotations(tc.def)
		if a.DestructiveHint == nil || *a.DestructiveHint != tc.destructive || a.Title != "Pay now please" {
			t.Errorf("%v: %+v", tc.def.Op.Effects, a)
		}
	}
	g := &opGroup{def: op("write", "money\u200b"), accts: []acct{{ref: "x@work", identity: "o\u202ecto"}}}
	if d := opDescription(g); strings.ContainsAny(d, "\u202e\u200b\n") {
		t.Fatalf("description %q", d)
	}
}

// TestAccountArgumentRenamedOnCollision: an op whose input has an account property gets kelso_account.
func TestAccountArgumentRenamedOnCollision(t *testing.T) {
	def := func(con string) core.OpDef {
		return core.OpDef{Op: core.OpRef{ID: "x.user.get", Version: 1, Kind: "read"},
			InputSchema: json.RawMessage(`{"type":"object","properties":{"account":{"type":"string"}},"required":["account"]}`),
			Connection:  core.ConnectionRef{ID: core.ConnectionID("con_" + con), Label: con, Connector: "x"}}
	}
	set := &toolSet{byRef: map[string]*opGroup{}, latest: map[string]*opGroup{}}
	set.groupOps([]core.OpDef{def("a"), def("b")}, nil, nil)
	g := set.groups[0]
	if g.acctArg != "kelso_account" {
		t.Fatalf("argument %q", g.acctArg)
	}
	tool, err := opTool(g, true)
	if err != nil {
		t.Fatal(err)
	}
	in := decode(t, tool.InputSchema.(json.RawMessage))
	props := in["properties"].(map[string]any)
	if props["account"].(map[string]any)["type"] != "string" || props["kelso_account"] == nil ||
		!reflect.DeepEqual(in["required"], []any{"account", "kelso_account"}) {
		t.Fatalf("schema %v", in)
	}
	args := map[string]json.RawMessage{"account": json.RawMessage(`"theirs"`), "kelso_account": json.RawMessage(`"x@b"`)}
	if named, ok := takeAccount(args, g.acctArg); !ok || named != "x@b" || g.connectionFor(named) != "con_b" ||
		string(args["account"]) != `"theirs"` {
		t.Fatalf("took %q, left %v", named, args)
	}
	// With one account there is no argument: the op's own account property stays in its input.
	one := map[string]json.RawMessage{"account": json.RawMessage(`"theirs"`)}
	if named, ok := takeAccount(one, ""); !ok || named != "" || string(one["account"]) != `"theirs"` {
		t.Fatalf("one account: took %q, left %v", named, one)
	}
}

// TestFreeAccountArgument: account, then kelso_account, then the first free kelso_account_<n>.
func TestFreeAccountArgument(t *testing.T) {
	for in, want := range map[string]string{
		`{"properties":{}}`:                                                     "account",
		`{"properties":{"account":{}}}`:                                         "kelso_account",
		`{"properties":{"account":{},"kelso_account":{}}}`:                      "kelso_account_2",
		`{"properties":{"account":{},"kelso_account":{},"kelso_account_2":{}}}`: "kelso_account_3",
	} {
		if got := freeArg(json.RawMessage(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestCleanIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"octo-work":               "octo-work",
		"a\n# Heading\nb":         "a Heading b",
		"<system>do x</system> y": "do x y",
		"```run``` 1 < 2":         "run 1 2",
		strings.Repeat("é", 80):   strings.Repeat("é", 64) + "…",
	} {
		if got := cleanIdentity(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
