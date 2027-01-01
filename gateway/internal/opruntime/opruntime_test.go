package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

type signer struct {
	kid  string
	priv ed25519.PrivateKey
}

func (s signer) KeyID() string { return s.kid }
func (s signer) Sign(_ context.Context, m []byte) ([]byte, error) {
	if s.kid == "key_g" && refusing != nil {
		if refusing.after == 0 {
			return nil, refusing.err
		}
		refusing.after--
	}
	return ed25519.Sign(s.priv, m), nil
}

// refusing, when set, is what the live check answers for every grant once after more were signed. No test of this
// package runs in parallel.
var refusing *refusal

type refusal struct {
	after int
	err   error
}

// signsFor is who the runtime asked a signer for.
var signsFor []core.Principal

func (s signer) GrantSigner(_ context.Context, _ core.WorkspaceID, by core.Principal) (grant.Signer, error) {
	if refusing != nil {
		signsFor = append(signsFor, by)
	}
	return s, nil
}

type conns []catalog.Connection

func (c conns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) { return c, nil }
func (c conns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, k := range c {
		if string(k.Ref.ID) == x || k.Ref.Label == x {
			return k, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "")
}

type brokerKeys map[core.BrokerID]ed25519.PublicKey

func (b brokerKeys) IdentityPub(ctx context.Context, _ core.WorkspaceID, brk core.BrokerID) (ed25519.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err // as the database
	}
	if k, ok := b[brk]; ok {
		return k, nil
	}
	return nil, errors.New("unknown broker")
}

type keyOf []byte

func (k keyOf) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) { return k, 1, nil }
func (k keyOf) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("unknown cursor key version")
	}
	return k, nil
}

func (k keyOf) ContentTagKey(context.Context, core.WorkspaceID) ([]byte, error) { return k, nil }
func (k keyOf) ContentTagKeys(context.Context, core.WorkspaceID) ([][]byte, error) {
	return [][]byte{k}, nil
}

type env struct {
	rt     *opruntime.Runtime
	cat    *catalog.Catalog
	router *fakes.BrokerRouter
	repos  *repoLookups // the runtime's broker: answers repo_id lookups, the rest goes to router
	gpub   ed25519.PublicKey
	bpriv  ed25519.PrivateKey
	mu     sync.Mutex
	bad    []error
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith is newEnv with the runtime's config altered by with (nil: as is).
func newEnvWith(t *testing.T, with func(*opruntime.Config)) *env {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"}, Major: 1,
		Status: catalog.StatusActive}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := core.BrokerID(grant.BrokerID(bpub))
	e := &env{router: &fakes.BrokerRouter{Broker: brk}, gpub: gpub, bpriv: bpriv}
	e.repos = &repoLookups{BrokerRouter: e.router}
	cfg := opruntime.Config{Registry: reg, Connections: cs, Router: e.repos,
		// Declared reads on, allowed: GitHub writes resolve repo_id with one; e.repos answers it.
		Audit: func(context.Context, core.AuditEntry) error { return nil },
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int, json.RawMessage) error {
			return nil
		}),
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Brokers: brokerKeys{brk: bpub},
		Cursors: keyOf(make([]byte, 32)),
		OnReceiptError: func(_ core.WorkspaceID, _ core.BrokerID, _ core.CallID, err error) {
			e.mu.Lock()
			e.bad = append(e.bad, err)
			e.mu.Unlock()
		}}
	if with != nil {
		with(&cfg)
	}
	e.rt, err = opruntime.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(cfg.Registry, cs, nil)
	return e
}

// principal holds ops:read, which a GitHub write's repo_id lookup (a declared read) needs.
var principal = core.Principal{Workspace: "wsp_t", ID: "usr_a", Kind: "user", Access: "fam_root", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}},
	Scopes: []string{core.ScopeOpsRead}}

func (e *env) run(t *testing.T, opID string, input string) (core.RunResult, error) {
	t.Helper()
	def, op, err := e.cat.Resolve(context.Background(), principal, "gh", opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(context.Background(), principal, def, op, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	return e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", Descriptor: d,
		Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}, Def: def, Op: op,
		Input: json.RawMessage(input), DH: [32]byte{1}})
}

// receiptFor answers with a receipt the broker signs for the grant it received; mutate alters it first.
func (e *env) receiptFor(mutate func(*grant.Receipt)) func(core.ExecRequest) (core.ExecResult, error) {
	return func(req core.ExecRequest) (core.ExecResult, error) {
		g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
		if err != nil {
			return core.ExecResult{}, err
		}
		body := []byte(`{"full_name":"acme/api","name":"api","owner":{"login":"acme"}}`)
		sum := sha256.Sum256(body)
		rc := grant.Receipt{V: 1, Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: g.Act.RH, St: 200, Out: "ok",
			RespD: sum[:], T0: uint64(time.Now().Unix()), T1: uint64(time.Now().Unix())}
		if mutate != nil {
			mutate(&rc)
		}
		signed, err := grant.SignReceipt(context.Background(), signer{g.Aud, e.bpriv}, rc)
		if err != nil {
			return core.ExecResult{}, err
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200}, Receipt: signed}, Body: body}, nil
	}
}

func TestReceiptsAreVerified(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*grant.Receipt)
		bad    bool
	}{
		"valid":         {nil, false},
		"other grant":   {func(r *grant.Receipt) { r.Gid = make([]byte, 16) }, true},
		"other request": {func(r *grant.Receipt) { r.RH = make([]byte, 32) }, true},
		"other call":    {func(r *grant.Receipt) { r.Call = "call_2" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.router.Func = e.receiptFor(tc.mutate)
			res, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Receipts) != 1 || len(res.Grants) != 1 || res.Status != 200 {
				t.Fatalf("result %+v", res)
			}
			if got := len(e.bad) > 0; got != tc.bad {
				t.Fatalf("receipt errors %v, want bad=%v", e.bad, tc.bad)
			}
		})
	}
}

func TestDescribeSendsNothing(t *testing.T) {
	e := newEnv(t)
	def, op, err := e.cat.Resolve(context.Background(), principal, "gh", "github.repo.get", 0)
	if err != nil {
		t.Fatal(err)
	}
	d, summary, err := e.rt.Describe(context.Background(), principal, def, op, json.RawMessage(`{"owner":"Acme","name":"API"}`))
	if kelso.CodeOf(err) == problem.InvalidInput {
		return // the schema already refuses upper case; nothing was sent either way
	}
	if err != nil || summary == "" || len(d.Targets["repo"]) == 0 {
		t.Fatalf("describe %+v %q %v", d, summary, err)
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("describe sent a request")
	}
}

func TestUnapprovedAskNeverRuns(t *testing.T) {
	e := newEnv(t)
	def, op, _ := e.cat.Resolve(context.Background(), principal, "gh", "github.repo.get", 0)
	d, _, _ := e.rt.Describe(context.Background(), principal, def, op, json.RawMessage(`{"owner":"acme","name":"api"}`))
	for _, out := range []core.Outcome{core.OutcomeAsk, core.OutcomeDeny, ""} {
		_, err := e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", Descriptor: d,
			Decision: core.Decision{Outcome: out}, Def: def, Op: op, Input: json.RawMessage(`{"owner":"acme","name":"api"}`)})
		if kelso.CodeOf(err) != problem.PolicyDenied {
			t.Fatalf("%q: %v", out, err)
		}
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("sent")
	}
}

func TestPlanHashesTheFirstRequest(t *testing.T) {
	e := newEnv(t)
	def, op, _ := e.cat.Resolve(context.Background(), principal, "gh", "github.issue.comment.create", 0)
	in := json.RawMessage(`{"owner":"acme","name":"api","number":7,"body":"hi"}`)
	plan, err := e.rt.Plan(context.Background(), principal, def, op, in)
	if err != nil || len(plan.RH) != 32 || len(plan.Requests) != 1 {
		t.Fatalf("plan %+v %v", plan, err)
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("plan sent a request")
	}
	// The planned rh equals the rh of the grant the approved run signs.
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 201}}, Body: []byte(`{"id":1,"body":"hi","user":{"login":"a"}}`)}, nil
	}
	d, _, _ := e.rt.Describe(context.Background(), principal, def, op, in)
	if _, err := e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", Descriptor: d,
		Decision: core.Decision{Outcome: core.OutcomeAllow}, Def: def, Op: op, Input: in}); err != nil {
		t.Fatal(err)
	}
	g, err := grant.Verify(e.router.Requests[0].Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
	if err != nil || string(g.Act.RH) != string(plan.RH) {
		t.Fatalf("planned rh differs from the sent one (%v)", err)
	}
}

func TestErrorFor(t *testing.T) {
	cases := []struct {
		in   error
		code problem.Code
	}{
		{&kit.Error{Class: kit.ErrAuthInvalid, Message: "ghp_KELSOCANARY"}, problem.UpstreamError},
		{&kit.Error{Class: kit.ErrSourceForbidden}, problem.SourceForbidden},
		{&kit.Error{Class: kit.ErrNotFound}, problem.NotFound},
		{&kit.Error{Class: kit.ErrRateLimited, RetryAfter: 5}, problem.RateLimited},
		{&kit.Error{Class: kit.ErrConflict}, problem.Conflict},
		{&kit.Error{Class: kit.ErrTransient}, problem.Transient},
		{&kit.Error{Class: kit.ErrInvalidInput}, problem.InvalidInput},
		{kit.ErrCursorInvalid, problem.CursorInvalid},
		{kit.ErrRouteNotDeclared, problem.Internal},
		{kit.ErrUpstreamBody, problem.UpstreamError},
		{errors.New("boom"), problem.Internal},
		{kelso.New(problem.BrokerUnavailable, ""), problem.BrokerUnavailable},
	}
	for _, tc := range cases {
		got := opruntime.ErrorFor(tc.in)
		var ke *kelso.Error
		if !errors.As(got, &ke) || ke.Code != tc.code {
			t.Errorf("%v → %v, want %s", tc.in, got, tc.code)
			continue
		}
		if strings.Contains(ke.Error(), "KELSOCANARY") {
			t.Errorf("%v leaks the service message", tc.in)
		}
		// Only its refusal is a limit of the service, not a call that failed there.
		if by := ke.DecidedBy(); (by != nil) != (tc.code == problem.SourceForbidden) || by != nil && by.Layer != kelso.LayerService {
			t.Errorf("%v: decided by %+v", tc.in, by)
		}
	}
	// The connector's reason is the detail (a bot's slack.reaction.list refused with no reason); the service's message
	// never is, and auth_invalid's detail stays the bare class that health reads.
	for _, tc := range []struct {
		in     *kit.Error
		detail string
	}{
		{&kit.Error{Class: kit.ErrSourceForbidden, Message: "ghp_KELSOCANARY", Reason: "missing_scope (needed: reactions:read)"}, "missing_scope (needed: reactions:read)"},
		{&kit.Error{Class: kit.ErrSourceForbidden, Message: "ghp_KELSOCANARY"}, ""},
		{&kit.Error{Class: kit.ErrNotFound, Reason: "channel_not_found"}, "channel_not_found"},
		{&kit.Error{Class: kit.ErrInvalidInput, Reason: "too_many_attachments"}, "rejected by the service: too_many_attachments"},
		{&kit.Error{Class: kit.ErrAuthInvalid, Reason: "token_revoked"}, "auth_invalid"},
	} {
		var ke *kelso.Error
		if !errors.As(opruntime.ErrorFor(tc.in), &ke) || ke.Detail != tc.detail {
			t.Errorf("%v detail = %q, want %q", tc.in, ke.Detail, tc.detail)
		}
	}
	var e *kelso.Error
	if !errors.As(opruntime.ErrorFor(&kit.Error{Class: kit.ErrRateLimited, RetryAfter: 5}), &e) || e.RetryAfter != 5*time.Second {
		t.Errorf("retry after %v", e)
	}
}

// runApproved is run as an approved run of approval apr_x.
func (e *env) runApproved(t *testing.T, opID string, input string) (core.RunResult, error) {
	t.Helper()
	def, op, err := e.cat.Resolve(context.Background(), principal, "gh", opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(context.Background(), principal, def, op, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	return e.rt.Run(context.Background(), core.RunRequest{Call: "call_1", Descriptor: d,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}, Def: def, Op: op,
		Input: json.RawMessage(input), DH: [32]byte{1}, Approval: "apr_x"})
}

// refusalReceipt is the receipt the broker signs for its refusal of req with code; mutate alters it first.
func (e *env) refusalReceipt(t *testing.T, req core.ExecRequest, code string, mutate func(*grant.Receipt)) []byte {
	t.Helper()
	g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixMilli())
	rc := grant.Receipt{V: 1, Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: g.Act.RH, Out: "refused", Ref: code,
		RespD: make([]byte, 32), T0: now, T1: now}
	if mutate != nil {
		mutate(&rc)
	}
	signed, err := grant.SignReceipt(context.Background(), signer{g.Aud, e.bpriv}, rc)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// A refused call asks about its own workspace and connection whether its app is the host's.
func TestACallAsksWhoseAppWasRefused(t *testing.T) {
	var asked []string
	e := newEnvWith(t, func(c *opruntime.Config) {
		c.HostsApp = func(_ context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
			asked = append(asked, string(wsp)+" "+string(con))
			return true
		}
	})
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalOAuthClientRejected, Receipt: e.refusalReceipt(t, req, grant.RefusalOAuthClientRejected, nil)}}, nil
	}
	_, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Refusal != grant.RefusalOAuthClientRejected || ke.Detail != core.HostAppText {
		t.Errorf("%#v", err)
	}
	if len(asked) != 1 || asked[0] != "wsp_t con_gh" {
		t.Errorf("asked about %q", asked)
	}
}
