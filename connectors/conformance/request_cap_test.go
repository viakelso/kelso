package conformance

import (
	"errors"
	"strconv"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// The Ctx counts an op run's own requests against kit.MaxRequests as the gateway does: the request past it is
// refused unsent and recorded as a violation (a read: kit.ErrRequestCap; a write: unknown_outcome); BeginRun starts
// a new run, and declared reads count apart.
func TestCtxRequestCap(t *testing.T) {
	m := base()
	for _, c := range []struct {
		op   int
		meth string
		want problem.Code
	}{
		{0, "GET", problem.InvalidInput},
		{2, "DELETE", problem.UnknownOutcome},
	} {
		t.Run(m.Ops[c.op].ID, func(t *testing.T) {
			ctx := NewCtx(t.Context(), m, m.Ops[c.op], kit.Connection{ID: "con_x"}, &Backend{}, testkit.Epoch)
			ctx.respond = echo(200, m)
			send := func(i int) error {
				_, err := ctx.DoRaw(ctx.Request(c.meth, "/things/{id}", kit.Path(strconv.Itoa(i))))
				return err
			}
			for i := range kit.MaxRequests {
				if err := send(i); err != nil {
					t.Fatalf("request %d: %v", i+1, err)
				}
			}
			err := send(kit.MaxRequests)
			var ce *kit.CallError
			if !errors.As(err, &ce) || ce.Code != c.want || len(ctx.Violations) != 1 {
				t.Fatalf("past the cap: %v, violations %v; want %s", err, ctx.Violations, c.want)
			}
			if c.want == problem.InvalidInput && !errors.Is(err, kit.ErrRequestCap) {
				t.Fatalf("a read past the cap: %v, want kit.ErrRequestCap", err)
			}
			if len(ctx.Sent) != kit.MaxRequests {
				t.Fatalf("sent %d, want %d: the request past the cap must not leave", len(ctx.Sent), kit.MaxRequests)
			}
			ctx.BeginRun()
			if err := send(0); err != nil {
				t.Fatalf("a new run: %v", err)
			}
		})
	}
}

// A raw declared read (a write's check) doesn't count against the run's cap (the gateway bounds declared reads apart).
func TestCtxRequestCapSkipsDeclaredReads(t *testing.T) {
	m := base()
	read := m.Ops[0]
	caller := read
	caller.ID, caller.Kind, caller.Risk, caller.Idempotency = "demo.thing.touch", manifest.KindWrite, 2, "natural"
	caller.Routes = []manifest.Route{{Method: "POST", Path: "/touch"}}
	caller.Reads = []string{read.ID}
	m.Ops = append(m.Ops, caller)
	ctx := NewCtx(t.Context(), m, caller, kit.Connection{ID: "con_x"}, &Backend{}, testkit.Epoch)
	ctx.respond = echo(200, m)
	for i := range kit.MaxRequests {
		if _, err := ctx.Read(read.ID, ctx.Request("GET", "/things/{id}", kit.Path(strconv.Itoa(i)))); err != nil {
			t.Fatalf("declared read %d: %v", i+1, err)
		}
	}
	for i := range kit.MaxRequests {
		if _, err := ctx.DoRaw(ctx.Request("POST", "/touch")); err != nil {
			t.Fatalf("own request %d after %d declared reads: %v", i+1, kit.MaxRequests, err)
		}
	}
	if len(ctx.Violations) != 0 {
		t.Fatalf("violations %v", ctx.Violations)
	}
}

// ReadLimit bounds a run's declared reads as the gateway does, and kit.ReadsLeft reports what is left; each run
// (BeginRun) starts again.
func TestCtxReadLimit(t *testing.T) {
	m := base()
	read := m.Ops[0]
	caller := read
	caller.ID, caller.Kind, caller.Risk, caller.Idempotency = "demo.thing.touch", manifest.KindWrite, 2, "natural"
	caller.Routes = []manifest.Route{{Method: "POST", Path: "/touch"}}
	caller.Reads = []string{read.ID}
	m.Ops = append(m.Ops, caller)
	ctx := NewCtx(t.Context(), m, caller, kit.Connection{ID: "con_x"}, &Backend{}, testkit.Epoch)
	ctx.respond = echo(200, m)
	ctx.ReadLimit = 2
	for run := range 2 {
		ctx.BeginRun()
		for i := range 2 {
			if n, ok := kit.ReadsLeft(ctx); !ok || n != 2-i {
				t.Fatalf("run %d read %d: %d left, %v", run, i, n, ok)
			}
			if _, err := ctx.Read(read.ID, ctx.Request("GET", "/things/{id}", kit.Path(strconv.Itoa(i)))); err != nil {
				t.Fatalf("run %d read %d: %v", run, i, err)
			}
		}
		if kit.CanRead(ctx, 1) {
			t.Fatal("a read past the limit")
		}
		var ce *kit.CallError
		if _, err := ctx.Read(read.ID, ctx.Request("GET", "/things/{id}", kit.Path("9"))); !errors.As(err, &ce) || ce.Code != problem.LimitExceeded {
			t.Fatalf("run %d: read past the limit: %v", run, err)
		}
	}
}
