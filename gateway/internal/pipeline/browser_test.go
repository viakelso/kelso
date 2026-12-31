package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A pretend provider's connector. Its service answers everything with the browser's address in it, as real ones do.
type ptSession struct {
	ID, Project, State, URL string
	More                    bool
}

func ptOp[Out any](role, method, path string, of func(ptSession, kit.BrowserIn) Out) kit.AnyOp {
	op := kit.Op[kit.BrowserIn, Out]{ID: manifest.BrowserOp("pretend", role), Version: 1, Title: role, Summary: "Browser " + role,
		Run: func(ctx kit.Ctx, in kit.BrowserIn) (Out, error) {
			var opts []kit.RequestOption
			if strings.Contains(path, "{id}") {
				id := in.Browser
				if id != "b1" {
					id = "unchecked" // nothing here helps the gateway to refuse a bad id
				}
				opts = append(opts, kit.PathParam("id", id))
			}
			if role == manifest.BrowserStart {
				opts = append(opts, kit.JSON(in))
			}
			var s ptSession
			if err := ctx.Do(ctx.Request(method, path, opts...), &s); err != nil {
				return *new(Out), err
			}
			return of(s, in), nil
		}}
	if method == "POST" || method == "DELETE" {
		op.Preview = func(kit.Ctx, kit.BrowserIn) (kit.Preview, error) { return kit.Preview{Text: role}, nil }
	}
	return op
}

func pretendProvider(t *testing.T) *catalog.Registry {
	t.Helper()
	op := func(role, kind, method, path string) manifest.Op {
		o := manifest.Op{ID: manifest.BrowserOp("pretend", role), Version: 1, Kind: kind, Risk: 1, Effects: []string{},
			Routes: []manifest.Route{{Method: method, Path: path}}}
		if kind == manifest.KindWrite {
			o.Risk, o.Wire, o.Idempotency = 2, manifest.WireSingle, manifest.IdempotencyAtMostOnce
		}
		return o
	}
	m := manifest.Manifest{ID: "pretend", Version: "1.0.0", Contract: 1, Browsers: true,
		Auth:    manifest.Auth{Variants: []manifest.AuthVariant{{ID: "key", Kind: manifest.AuthBearer}}},
		Account: &manifest.Account{Probe: manifest.Probe{Method: "GET", Path: "/me"}, ID: manifest.Pointers{"/id"}},
		Fence:   map[string][]string{"default": {"https://browsers.example/"}},
		Ops: []manifest.Op{
			op(manifest.BrowserAccount, manifest.KindRead, "GET", "/profile"), op(manifest.BrowserStart, manifest.KindWrite, "POST", "/sessions"),
			op(manifest.BrowserFind, manifest.KindRead, "GET", "/sessions"), op(manifest.BrowserStatus, manifest.KindRead, "GET", "/sessions/{id}"),
			op(manifest.BrowserEnd, manifest.KindWrite, "DELETE", "/sessions/{id}"),
			op(manifest.BrowserAddress, manifest.KindRead, "GET", "/sessions/{id}/debug"),
		}}
	for _, f := range manifest.Lint(m) {
		if strings.HasPrefix(f.Code, "browsers_") {
			t.Fatal(f)
		}
	}
	reg, err := catalog.NewRegistry(catalog.Source{Manifest: m, Connector: kit.Connector{ID: "pretend", Major: 1, Ops: []kit.AnyOp{
		ptOp(manifest.BrowserAccount, "GET", "/profile", func(s ptSession, _ kit.BrowserIn) kit.BrowserAccount { return kit.BrowserAccount{Account: s.Project} }),
		ptOp(manifest.BrowserStart, "POST", "/sessions", func(s ptSession, _ kit.BrowserIn) kit.Browser {
			return kit.Browser{Browser: s.ID}
		}),
		ptOp(manifest.BrowserFind, "GET", "/sessions", func(s ptSession, in kit.BrowserIn) kit.BrowserList {
			return kit.BrowserList{Browsers: []kit.Browser{{Browser: s.ID, Namespace: in.Namespace, Run: in.Run}}, All: !s.More}
		}),
		ptOp(manifest.BrowserStatus, "GET", "/sessions/{id}", func(s ptSession, _ kit.BrowserIn) kit.BrowserStatus { return kit.BrowserStatus{Status: s.State} }),
		ptOp(manifest.BrowserEnd, "DELETE", "/sessions/{id}", func(ptSession, kit.BrowserIn) kit.BrowserEnding { return kit.BrowserEnding{} }),
		ptOp(manifest.BrowserAddress, "GET", "/sessions/{id}/debug", func(s ptSession, _ kit.BrowserIn) kit.BrowserAddress { return kit.BrowserAddress{Address: s.URL} }),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// providerWorld has a connection of the pretend provider that the broker lets everything run on, altered by alter.
func providerWorld(t *testing.T, alter func(*catalog.Connection)) (*world, browsers.Provider, browsers.Run, string) {
	t.Helper()
	w := newWorldReg(t, "pretend", func(c *catalog.Connection) {
		c.Ref.Access, c.Ref.Ceiling = "read_write", &core.CeilingFacts{Files: "deny", Ops: []string{"pretend.*"}}
		if alter != nil {
			alter(c)
		}
	}, pretendProvider(t))
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"nobody"}}
	}
	secret := "wss://browsers.example/" + canary.New("address")
	w.router.Func = answers(200, `{"id":"b1","project":"prj_1","state":"runs","url":"`+secret+`"}`)
	return w, browsers.Connected(w.p, browsers.Promises{Limit: time.Hour, Marks: true}), browsers.Run{Workspace: w.wsp, Provider: w.conn.Ref.ID, Namespace: "kelso-n", ID: "brr_1",
		Root: w.user, Session: "brs_1", External: "b1", Reason: "asked"}, secret
}

func (w *world) keyset() grant.Keyset {
	return grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
}

func answers(status uint32, body string) func(core.ExecRequest) (core.ExecResult, error) {
	return func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: status, BodySize: uint64(len(body))}}, Body: []byte(body)}, nil
	}
}

// The browser sessions say whether a start may still go out, and nothing says it of an end: neither the policy nor an access
// that is over keeps a browser running.
func TestBrowserCallsAreJudgedByTheirCaller(t *testing.T) {
	w, _, run, _ := providerWorld(t, nil)
	w.p = w.with(func(cfg *pipeline.Config) {
		cfg.Stands = func(context.Context, core.Descriptor) (core.Principal, error) {
			t.Error("judged as somebody's call")
			return core.Principal{}, kelso.New(problem.Unauthenticated, "")
		}
	})
	at, asked := browsers.Connected(w.p, browsers.Promises{Limit: time.Hour, Marks: true}), 0
	over := core.WithJudge(context.Background(), core.Judge{May: func(context.Context) error {
		asked++
		return kelso.New(problem.Transient, "the browser session is over")
	}})
	if _, err := at.Start(over, run, browsers.Start{Profile: "p1"}); !errors.Is(err, browsers.ErrNotSent) {
		t.Errorf("a start: %v", err)
	}
	if _, err := at.Address(over, run); err == nil {
		t.Error("an address for a session that is over")
	}
	if asked != 2 || len(w.router.Requests) != 0 {
		t.Errorf("asked %d times, %d sent", asked, len(w.router.Requests))
	}
	if err := at.End(context.Background(), run); err != nil || len(w.router.Requests) != 1 {
		t.Errorf("an end: %v", err)
	}
}

// Every request at a provider is one ordinary grant for one request, in the name of the person alone. No policy is asked, and
// the browser's address goes to the caller and nowhere else.
func TestBrowserCalls(t *testing.T) {
	ctx := context.Background()
	w, at, run, secret := providerWorld(t, nil)
	w.filter.Under = func(core.WorkspaceID) { t.Error("an answer was screened") }
	account, err := at.Account(ctx, w.wsp, w.conn.Ref.ID, w.user, "p1")
	if err != nil || account != "prj_1" {
		t.Fatal(account, err)
	}
	if b, err := at.Start(ctx, run, browsers.Start{Profile: "p1", Limit: time.Minute}); err != nil || b.ID != "b1" {
		t.Fatal(b, err)
	}
	if l, err := at.Find(ctx, run); err != nil || len(l) != 1 || l[0].ID != "b1" || l[0].Namespace != "kelso-n" || l[0].Run != "brr_1" {
		t.Fatal(l, err)
	}
	if s, err := at.Status(ctx, run); err != nil || s != browsers.StatusRuns {
		t.Fatal(s, err)
	}
	if err := at.End(ctx, run); err != nil {
		t.Fatal(err)
	}
	if a, err := at.Address(ctx, run); err != nil || a != secret {
		t.Fatal(err)
	}
	entries := w.audit.Entries()
	want := []struct{ op, by, actor string }{
		{"pretend.profile.get@1", "browser_opener", ""}, {"pretend.session.start@1", "browser_opener", ""},
		{"pretend.session.list@1", "browser_search", "system"}, {"pretend.session.get@1", "browser_session", "system"},
		{"pretend.session.end@1", "browser_session", "system"}, {"pretend.session.address@1", "browser_opener", ""},
	}
	if len(entries) != len(want) || len(w.router.Requests) != len(want) {
		t.Fatalf("%d entries, %d requests", len(entries), len(w.router.Requests))
	}
	ks := w.keyset()
	for i, e := range entries {
		actor, _ := e.Fields["actor"].(string)
		if e.Event != "call.completed" || e.Fields["op"] != want[i].op || e.Fields["authorized_by"] != want[i].by || actor != want[i].actor {
			t.Errorf("entry %d: %s %v", i, e.Event, e.Fields)
		}
		if i > 0 && !reflect.DeepEqual(e.Fields["browser"], map[string]any{"session": "brs_1", "run": "brr_1", "reason": "asked"}) {
			t.Errorf("entry %d names %v", i, e.Fields["browser"])
		}
		if s := fmt.Sprint(e.Fields); canary.Contains([]byte(s)) {
			t.Errorf("entry %d has the address", i)
		}
		g, err := grant.Verify(w.router.Requests[i].Exec.GetGrant(), ks)
		if err != nil || g.Chain.Root != string(w.user) || g.Chain.Leaf != string(w.user) {
			t.Errorf("grant %d: %+v %v", i, g.Chain, err)
		}
	}
}

// Nobody but the gateway can use a provider's operations: they are listed to nobody, a call finds none, and there is no raw
// request beside them. The gateway's own call reaches nothing else.
func TestBrowserOpsAreNobodys(t *testing.T) {
	ctx := context.Background()
	w, _, run, _ := providerWorld(t, nil)
	w.policy.Func = allowAll
	pr := w.principal()
	if l, err := w.cat.Ops(ctx, pr); err != nil || len(l) != 0 {
		t.Errorf("%d ops are listed: %v", len(l), err)
	}
	c, err := w.cat.OpCategories(ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	for op, more := range c["work-github"] { // OpsExplicit is a list of ops and no op
		if op != core.OpsExplicit || len(more) != 0 {
			t.Errorf("settings are offered for %s %v", op, more)
		}
	}
	roles := []string{manifest.BrowserAccount, manifest.BrowserStart, manifest.BrowserFind, manifest.BrowserStatus, manifest.BrowserEnd, manifest.BrowserAddress}
	for _, role := range roles {
		op := manifest.BrowserOp("pretend", role)
		if _, err := w.call(op, map[string]any{"browser": "b1"}); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("a call of %s: %v", op, err)
		}
		for _, other := range roles {
			_, _, err := w.cat.Resolve(core.WithBrowser(ctx, other), pr, string(run.Provider), op, 0)
			if (err == nil) != (role == other) {
				t.Errorf("%s under the mark for %s: %v", op, other, err)
			}
		}
		for _, mark := range []func(context.Context) context.Context{core.WithRenewal, core.WithEnding} {
			if _, _, err := w.cat.Resolve(mark(ctx), pr, string(run.Provider), op, 0); err == nil {
				t.Errorf("%s resolves for a kept item", op)
			}
		}
	}
	for _, tier := range []string{"http.raw", "graphql.raw", manifest.ToolOp} {
		if _, err := w.cat.RawConnection(ctx, pr, string(run.Provider), tier); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("%s: %v", tier, err)
		}
	}
	// At another connector the gateway's own call finds nothing, whatever its ops are called.
	gh := newWorld(t)
	if _, err := gh.p.Browser(ctx, core.BrowserCall{Workspace: gh.wsp, Provider: gh.conn.Ref.ID, Root: gh.user, Role: manifest.BrowserEnd, Input: []byte(`{}`)}); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("at another connector: %v", err)
	}
	if n := len(w.router.Requests) + len(gh.router.Requests); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

// A browser must always be able to end: on a connection the gateway has stopped or removed, for somebody who can't see it any
// more. Nothing starts there and no address is given.
func TestBrowserEndsOnAStoppedConnection(t *testing.T) {
	ctx := context.Background()
	for _, status := range []string{catalog.StatusDisabled, catalog.StatusRemoved} {
		w, at, run, _ := providerWorld(t, func(c *catalog.Connection) { c.Status = status })
		w.cat.UseMembership(&fakes.Membership{Members: map[core.ConnectionID][]core.UserID{run.Provider: {"usr_other"}}})
		_, serr := at.Start(ctx, run, browsers.Start{Profile: "p1"})
		_, aerr := at.Address(ctx, run)
		if !errors.Is(serr, browsers.ErrRefused) || aerr == nil || len(w.router.Requests) != 0 {
			t.Errorf("%s: start %v, address %v, %d requests", status, serr, aerr, len(w.router.Requests))
		}
		_, ferr := at.Find(ctx, run)
		_, terr := at.Status(ctx, run)
		if err := errors.Join(ferr, terr, at.End(ctx, run)); err != nil {
			t.Errorf("%s: %v", status, err)
		}
	}
	// Whoever may use a profile needn't see the provider's connection.
	w, at, run, _ := providerWorld(t, nil)
	w.cat.UseMembership(&fakes.Membership{Members: map[core.ConnectionID][]core.UserID{run.Provider: {"usr_other"}}})
	if _, err := at.Start(ctx, run, browsers.Start{Profile: "p1"}); err != nil {
		t.Error(err)
	}
	// But a personal one works for its owner alone.
	w, at, run, _ = providerWorld(t, func(c *catalog.Connection) { c.Ref.Scope, c.Ref.Owner = "personal", "usr_other" })
	if _, err := at.Start(ctx, run, browsers.Start{Profile: "p1"}); !errors.Is(err, browsers.ErrRefused) || len(w.router.Requests) != 0 {
		t.Errorf("at somebody's own provider: %v", err)
	}
}

// Nothing starts where the broker wouldn't let the gateway end it.
func TestBrowserStartNeedsAnEnd(t *testing.T) {
	ops := func(l ...string) func(*catalog.Connection) {
		return func(c *catalog.Connection) { c.Ref.Ceiling.Ops = l }
	}
	start, find, status, end := "pretend.session.start", "pretend.session.list", "pretend.session.get", "pretend.session.end"
	for name, c := range map[string]struct {
		alter func(*catalog.Connection)
		ok    bool
	}{
		"all four":        {ops(start, find, status, end), true},
		"no end":          {ops(start, find, status), false},
		"no status":       {ops(start, find, end), false},
		"no search":       {ops(start, status, end), false},
		"only reads":      {func(c *catalog.Connection) { c.Ref.Access = "read" }, false},
		"not reported":    {func(c *catalog.Connection) { c.Ref.Ceiling = nil }, false},
		"for others only": {func(c *catalog.Connection) { c.Ref.Ceiling.Roots = []string{"usr_other"} }, false},
	} {
		w, at, run, _ := providerWorld(t, c.alter)
		_, err := at.Start(context.Background(), run, browsers.Start{Profile: "p1"})
		if c.ok && err != nil || !c.ok && !errors.Is(err, browsers.ErrRefused) || (len(w.router.Requests) == 1) != c.ok {
			t.Errorf("%s: %v, %d requests", name, err, len(w.router.Requests))
		}
	}
}

// Only what proves that no browser has started may say so: anything else would free the profile while one may run.
func TestBrowserStartErrors(t *testing.T) {
	broker := func(s brokerv1.ExecResult_Status) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: s}}, nil
		}
	}
	for name, c := range map[string]struct {
		answer  func(core.ExecRequest) (core.ExecResult, error)
		offline bool
		want    error // nil: nobody knows
	}{
		"no broker":          {offline: true, want: browsers.ErrNotSent},
		"400":                {answer: answers(400, `{}`), want: browsers.ErrRefused},
		"401":                {answer: answers(401, `{}`), want: browsers.ErrRefused},
		"403":                {answer: answers(403, `{}`), want: browsers.ErrRefused},
		"404":                {answer: answers(404, `{}`), want: browsers.ErrRefused},
		"429":                {answer: answers(429, `{}`), want: browsers.ErrNotSent},
		"409":                {answer: answers(409, `{}`)},
		"408":                {answer: answers(408, `{}`)},
		"500":                {answer: answers(500, `{}`)},
		"503":                {answer: answers(503, `{}`)},
		"no json":            {answer: answers(200, `<html>`)},
		"the broker lost it": {answer: broker(brokerv1.ExecResult_UNKNOWN_OUTCOME)},
		"the broker failed":  {answer: broker(brokerv1.ExecResult_FAILED)},
		"no answer in time":  {answer: func(core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, context.DeadlineExceeded }},
		"the tunnel is full": {answer: func(core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, kelso.New(problem.RateLimited, "") // before anything was sent
		}, want: browsers.ErrNotSent},
	} {
		w, at, run, _ := providerWorld(t, nil)
		w.router.Func = c.answer
		if c.offline {
			w.router.Broker = ""
		}
		b, err := at.Start(context.Background(), run, browsers.Start{Profile: "p1"})
		known := errors.Is(err, browsers.ErrNotSent) || errors.Is(err, browsers.ErrRefused)
		if err == nil || b.ID != "" || known != (c.want != nil) || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if !c.offline && len(w.router.Requests) != 1 {
			t.Errorf("%s: %d requests", name, len(w.router.Requests))
		}
	}
}

// A start is signed for as long as its attempt is fresh, and not at all afterwards: a machine that was suspended in between must
// not send it when it wakes.
func TestBrowserStartInTime(t *testing.T) {
	for _, late := range []time.Duration{10 * time.Second, time.Minute} {
		w, at, run, _ := providerWorld(t, nil)
		run.Sent = time.Now().Add(-late)
		_, err := at.Start(context.Background(), run, browsers.Start{Profile: "p1"})
		if late == time.Minute {
			if !errors.Is(err, browsers.ErrNotSent) || len(w.router.Requests) != 0 {
				t.Errorf("a minute late: %v, %d requests", err, len(w.router.Requests))
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		g, err := grant.Verify(w.router.Requests[0].Exec.GetGrant(), w.keyset())
		if err != nil || int64(g.Exp) != run.Sent.Add(30*time.Second).Unix() {
			t.Errorf("signed until %d, stored at %d: %v", g.Exp, run.Sent.Unix(), err)
		}
	}
}

// failingAudit can't write once a call has run.
type failingAudit struct{ *fakes.AuditLog }

func (failingAudit) Append(context.Context, *store.Queries, core.AuditEntry) error {
	return errors.New("no database")
}

// A browser that has started is told of, also when the gateway can't record the call.
func TestBrowserStartedWithoutARecord(t *testing.T) {
	w, _, run, _ := providerWorld(t, nil)
	p := w.with(func(c *pipeline.Config) { c.Audit = failingAudit{w.audit} })
	b, err := browsers.Connected(p, browsers.Promises{}).Start(context.Background(), run, browsers.Start{Profile: "p1"})
	if err == nil || errors.Is(err, browsers.ErrNotSent) || errors.Is(err, browsers.ErrRefused) || b.ID != "b1" {
		t.Error(b, err)
	}
}

// A list that isn't complete proves nothing, an unknown status is none, a request without a browser's id could mean all of
// them, and no error quotes the provider.
func TestBrowserAnswers(t *testing.T) {
	ctx := context.Background()
	w, at, run, _ := providerWorld(t, nil)
	w.router.Func = answers(200, `{"id":"b1","more":true,"state":"paused"}`)
	if _, err := at.Find(ctx, run); err == nil {
		t.Error("an incomplete list was taken")
	}
	if s, err := at.Status(ctx, run); err != nil || s != browsers.StatusUnknown {
		t.Error(s, err)
	}
	if _, err := at.Address(ctx, run); err == nil {
		t.Error("no address was taken for one")
	}
	if _, err := at.Account(ctx, w.wsp, run.Provider, w.user, "p1"); err == nil {
		t.Error("no account was taken for one")
	}
	w.router.Func = answers(500, `{"message":"`+canary.New("answer")+`"}`)
	_, ferr := at.Find(ctx, run)
	_, serr := at.Start(ctx, run, browsers.Start{Profile: "p1"})
	for _, err := range []error{ferr, serr, at.End(ctx, run)} {
		if err == nil || canary.Contains([]byte(fmt.Sprintf("%v %+v", err, err))) {
			t.Error("missing, or quotes the provider")
		}
	}
	sent := len(w.router.Requests)
	for _, id := range []string{"", ".", "a/b"} {
		run.External = id
		_, serr := at.Status(ctx, run)
		_, aerr := at.Address(ctx, run)
		if errs := []error{serr, aerr, at.End(ctx, run)}; slices.Contains(errs, nil) || len(w.router.Requests) != sent {
			t.Errorf("%q: %v", id, errs)
		}
	}
}
