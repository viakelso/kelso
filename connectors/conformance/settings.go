package conformance

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// CountSettings checks a connector's count settings (09 Connection settings) against its manifest: each is
// declared with kit.CountPattern and the default the connector applies (defaults), required and no fence template
// uses it; the gateway refuses a value that isn't a count from 1 up and takes any count; and a change of one, either
// way, is a widening (config). base is the rest of a valid config (a host the fence takes, or nil).
func CountSettings(t *testing.T, connector string, major uint, m manifest.Manifest, base map[string]string, defaults map[string]int) {
	t.Helper()
	with := func(name, v string) map[string]string {
		cfg := map[string]string{}
		for k, x := range base {
			cfg[k] = x
		}
		if v != "" {
			cfg[name] = v
		}
		return cfg
	}
	record := func(cfg map[string]string) brokerlocal.ConnectionRecord {
		f, err := manifest.ResolveFence(m, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: "con_settings1", Connector: connector, Major: major,
			Config: cfg, Fence: f, Slots: manifest.Slots(m), Scope: brokerlocal.ScopeShared, Status: brokerlocal.StatusActive,
			Ceiling: brokerlocal.DefaultCreationCap()}
	}
	for name, def := range defaults {
		f, ok := m.ConfigField(name)
		if !ok || f.Default != strconv.Itoa(def) || f.Pattern != kit.CountPattern || f.Optional {
			t.Errorf("%s: %+v, want default %d", name, f, def)
		}
		for _, bad := range []string{"0", "-1", "+5", "1.5", "1e3", "abc", " 5", "05", "0x10"} {
			if err := manifest.CheckConfig(m, with(name, bad)); err == nil {
				t.Errorf("%s=%q accepted", name, bad)
			}
		}
		for _, good := range []string{"1", "100", "5000000", "99999999999999999999999"} {
			if err := manifest.CheckConfig(m, with(name, good)); err != nil {
				t.Errorf("%s=%q refused: %v", name, good, err)
			}
		}
		prev := record(with(name, strconv.Itoa(def)))
		if ok, f := manifest.RecordNarrowing(m, prev, prev); !ok {
			t.Fatalf("%s: reflexive: %q", name, f)
		}
		for _, v := range []string{strconv.Itoa(def + 1), "1", ""} {
			if ok, f := manifest.RecordNarrowing(m, prev, record(with(name, v))); ok || f != "config" {
				t.Errorf("%s=%q: narrowing %v %q", name, v, ok, f)
			}
		}
	}
	if err := manifest.CheckConfig(m, with("max_undeclared", "5")); err == nil {
		t.Error("an undeclared setting accepted")
	}
}

// CountRefused reports whether err is the refusal of an op whose count setting name isn't a count (kit.CountSetting).
func CountRefused(err error, name string) bool {
	var ce *kit.CallError
	return errors.As(err, &ce) && ce.Code == problem.Conflict && ce.Reason == "the connection's "+name+" setting is not a count from 1 up"
}

// ItemsCase is one op an items setting bounds: Input renders an input naming n items in Field.
type ItemsCase struct {
	Op    kit.AnyOp
	Field string
	Input func(n int) string
	// Write is set for an op with a preview, which refuses too, before anyone approves the call.
	Write bool
}

// ItemsSetting checks that the count setting name (default def) bounds each case's Field: def items pass and def+1
// are refused (invalid_input naming the field and the setting) before any request; a larger setting lets more
// through (the op goes on to send) and a smaller one refuses fewer; a stored value that isn't a count refuses the op. conn is the
// connection without the setting (its host) and c the connector, whose ops serve declared op reads; every request
// is answered 200 with an empty JSON object.
func ItemsSetting(t *testing.T, c kit.Connector, m manifest.Manifest, conn kit.Connection, name string, def int, cases []ItemsCase) {
	t.Helper()
	b := &Backend{Client: &http.Client{Transport: answerAll{}}, Credential: "settings-test-credential"}
	ctxFor := func(tc ItemsCase, v string) *Ctx {
		cfg := map[string]string{}
		for k, x := range conn.Config {
			cfg[k] = x
		}
		if v != "" {
			cfg[name] = v
		}
		cn := conn
		cn.Config = cfg
		var op manifest.Op
		for _, o := range m.Ops {
			if o.ID == tc.Op.Definition().ID {
				op = o
			}
		}
		if op.ID == "" {
			t.Fatalf("no manifest op %s", tc.Op.Definition().ID)
		}
		ctx := NewCtx(t.Context(), m, op, cn, b, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		ctx.Ops = c.Ops
		return ctx
	}
	for _, tc := range cases {
		id := tc.Op.Definition().ID
		over := func(err error) bool {
			var ce *kit.CallError
			return errors.As(err, &ce) && ce.Code == problem.InvalidInput && strings.HasPrefix(ce.Reason, "input."+tc.Field+": at most ") &&
				strings.HasSuffix(ce.Reason, "(the connection's "+name+")")
		}
		call := func(v string, n int) (*Ctx, error) {
			ctx := ctxFor(tc, v)
			_, err := tc.Op.Invoke(ctx, json.RawMessage(tc.Input(n)))
			return ctx, err
		}
		if ctx, err := call("", def); over(err) || len(ctx.Asked) == 0 {
			t.Errorf("%s: %d by default: %v, %d requests", id, def, err, len(ctx.Asked))
		}
		if ctx, err := call("", def+1); !over(err) || len(ctx.Asked) != 0 {
			t.Errorf("%s: %d by default: %v, %d requests", id, def+1, err, len(ctx.Asked))
		}
		if ctx, err := call(strconv.Itoa(def+5), def+5); over(err) || len(ctx.Asked) == 0 {
			t.Errorf("%s: %d at %s %d: %v, %d requests", id, def+5, name, def+5, err, len(ctx.Asked))
		}
		if ctx, err := call("1", 2); !over(err) || len(ctx.Asked) != 0 {
			t.Errorf("%s: 2 at %s 1: %v, %d requests", id, name, err, len(ctx.Asked))
		}
		if ctx, err := call("99999999999999999999999", def+1); over(err) || CountRefused(err, name) || len(ctx.Asked) == 0 {
			t.Errorf("%s: %s past an int: %v, %d requests", id, name, err, len(ctx.Asked))
		}
		if ctx, err := call("0", 1); !CountRefused(err, name) || len(ctx.Asked) != 0 {
			t.Errorf("%s: %s 0: %v, %d requests", id, name, err, len(ctx.Asked))
		}
		if tc.Write {
			ctx := ctxFor(tc, "")
			ctx.Previewing = true
			if _, err := tc.Op.RenderPreview(ctx, json.RawMessage(tc.Input(def+1))); !over(err) {
				t.Errorf("%s: the preview of %d: %v", id, def+1, err)
			}
		}
	}
}

// answerAll answers every request 200 with an empty JSON object.
type answerAll struct{}

func (answerAll) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
}
