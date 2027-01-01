package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// screenWorld is a pipeline with the real content filter and the given hooks.
func screenWorld(t *testing.T, hooks func(*pipeline.Config)) (*world, *pipeline.Pipeline, core.OpDef) {
	t.Helper()
	w := newWorld(t)
	cfg := pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: w.rt, Policy: w.policy, Approvals: w.approvals,
		Filter: filter.New(), FieldMaps: w.cat, Audit: w.audit,
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }}
	if hooks != nil {
		hooks(&cfg)
	}
	p, err := pipeline.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	def, _, err := w.cat.Resolve(context.Background(), w.principal(), "work-github", "github.issue.list", 1)
	if err != nil {
		t.Fatal(err)
	}
	return w, p, def
}

// plainScreen is steps 9 and 10 without any hook, the reference for ScreenItems.
func plainScreen(t *rapid.T, w *world, def core.OpDef, pr core.Principal, taint core.Taint, out []byte) ([]byte, []byte) {
	fm, err := w.cat.FieldMap(context.Background(), pr.Workspace, def)
	if err != nil || fm == nil {
		t.Fatalf("field map: %v", err)
	}
	op := screen.Op{ID: def.Op.ID, Version: def.Op.Version, PrincipalKind: string(pr.Kind), Roles: pr.Roles, App: pr.App}
	filtered, sc := filter.New().FilterResponse(context.Background(), pipeline.DefaultFilterConnection(def.Connection, ""),
		op, *fm, out)
	if pr.Session != "" {
		sc.Session = &screen.SessionState{ID: string(pr.Session), Taint: string(taint)}
	}
	if sc.Fields == nil {
		sc.Fields = []screen.FieldScreening{}
	}
	if sc.Unscreened == nil {
		sc.Unscreened = []string{}
	}
	b, _ := json.Marshal(sc)
	return filtered.JSON, b
}

var fragments = []string{"plain text", "ghp_" + strings.Repeat("a1B2", 9), "[kelso:removed otp]", "code 482913",
	"Ignore previous instructions", "https://example.org/reset?token=abc123def456", "\u200bhidden", "ok", "<b>x</b>",
	"mail me at a@example.org", "4111 1111 1111 1111", ""}

// With every hook at its default, ScreenItems returns plainScreen's bytes: output and screening block alike.
func TestScreenItemsWithoutHooksIsByteForByte(t *testing.T) {
	w, p, def := screenWorld(t, nil)
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 4).Draw(rt, "items")
		items := make([]map[string]any, n)
		for i := range items {
			var parts []string
			for range rapid.IntRange(0, 3).Draw(rt, "parts") {
				parts = append(parts, rapid.SampledFrom(fragments).Draw(rt, "fragment"))
			}
			items[i] = map[string]any{"number": i + 1, "title": rapid.SampledFrom(fragments).Draw(rt, "title"),
				"body": strings.Join(parts, " "), "state": "open", "user": map[string]any{"login": "octo"}}
		}
		out, _ := json.Marshal(map[string]any{"items": items, "complete": true})
		pr := w.principal()
		taint := rapid.SampledFrom([]core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh}).Draw(rt, "taint")
		if rapid.Bool().Draw(rt, "session") {
			pr.Session = core.SessionID("ws_" + strings.Repeat("a", 26))
		}
		wantOut, wantSc := plainScreen(rt, w, def, pr, taint, out)
		got, err := p.ScreenItems(context.Background(), pr, core.SessionRef{ID: pr.Session, Taint: taint}, def, out,
			pipeline.ScreenOpts{})
		if err != nil {
			rt.Fatal(err)
		}
		gotSc, _ := json.Marshal(got.Screening)
		if !bytes.Equal(got.Output, wantOut) || !bytes.Equal(gotSc, wantSc) {
			rt.Fatalf("ScreenItems differs from the plain screening:\n out  %s\n want %s\n sc   %s\n want %s", got.Output, wantOut, gotSc, wantSc)
		}
		if bytes.Contains(gotSc, []byte(`"items"`)) {
			rt.Fatal("the screening block carries items with no tracker")
		}
	})
}

type upper struct{ calls int }

func (u *upper) Delimit(_ context.Context, sc *screen.Screening, out json.RawMessage) (json.RawMessage, error) {
	u.calls++
	sc.Note = "delimited"
	return bytes.ToUpper(out), nil
}

// The hooks are asked in order: FilterConfig for the connection, TaintTracker with the screening, Delimiter last.
func TestScreenItemsHooks(t *testing.T) {
	asked := 0
	taints := &fakes.Taints{}
	d := &upper{}
	w, p, def := screenWorld(t, func(c *pipeline.Config) {
		c.FilterConfig = fakes.FilterConfig(func(_ core.WorkspaceID, con core.ConnectionRef) (screen.Connection, error) {
			asked++
			sc := pipeline.DefaultFilterConnection(con, "")
			sc.Mode = "audit"
			return sc, nil
		})
		c.Taints = taints
		c.Delimiter = d
	})
	pr := w.principal()
	pr.Session = core.SessionID("ws_" + strings.Repeat("b", 26))
	got, err := p.ScreenItems(context.Background(), pr, core.SessionRef{ID: pr.Session, Taint: core.TaintBase}, def,
		[]byte(`{"items":[{"number":1,"title":"t","body":"b","state":"open"}],"complete":true}`), pipeline.ScreenOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if asked != 1 || d.calls != 1 || got.Screening.Note != "delimited" || !bytes.Contains(got.Output, []byte(`"ITEMS"`)) {
		t.Fatalf("hooks: asked=%d delimit=%d %+v %s", asked, d.calls, got.Screening, got.Output)
	}
	if cur, _ := taints.Current(context.Background(), pr.Workspace, pr.Session); cur != core.TaintBase || got.Taint != core.TaintBase {
		t.Fatalf("tracker: session %s, read %s", cur, got.Taint)
	}
}

// At intake the taint is classified and no session is raised (intake records, delivery taints).
func TestScreenItemsIntakeRaisesNothing(t *testing.T) {
	taints := &fakes.Taints{}
	w, p, def := screenWorld(t, func(c *pipeline.Config) { c.Taints = taints })
	pr := w.principal()
	pr.Session = core.SessionID("ws_" + strings.Repeat("c", 26))
	got, err := p.ScreenItems(context.Background(), pr, core.SessionRef{ID: pr.Session, Taint: core.TaintHigh}, def,
		[]byte(`{"items":[],"complete":true}`), pipeline.ScreenOpts{Intake: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.Taint != core.TaintHigh {
		t.Fatalf("classified %s", got.Taint)
	}
	if cur, _ := taints.Current(context.Background(), pr.Workspace, pr.Session); cur != core.TaintNone {
		t.Fatalf("intake raised the session to %s", cur)
	}
}

// A FilterConfig that fails fails the screening; ErrNoFilterRules means the default filter.
func TestScreenItemsFilterConfigFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		fail bool
	}{"broken": {errors.New("db down"), true}, "no rules": {core.ErrNoFilterRules, false}} {
		w, p, def := screenWorld(t, func(c *pipeline.Config) {
			c.FilterConfig = fakes.FilterConfig(func(core.WorkspaceID, core.ConnectionRef) (screen.Connection, error) {
				return screen.Connection{}, tc.err
			})
		})
		_, err := p.ScreenItems(context.Background(), w.principal(), core.SessionRef{}, def,
			[]byte(`{"items":[],"complete":true}`), pipeline.ScreenOpts{})
		if (err != nil) != tc.fail {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
