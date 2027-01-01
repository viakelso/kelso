package contentcfg_test

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/contentcfg"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

var withheldIDs = regexp.MustCompile(`w_[a-z0-9]+`)

const (
	wsp     = core.WorkspaceID("wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	mailID  = core.ConnectionID("con_mailaaaaaaaaaaaaaaaaaaaaaa")
	account = "me@corp.example"
)

var mail = core.ConnectionRef{ID: mailID, Label: "work-mail", Connector: "google", Scope: "personal"}

// source serves one compiled policy, or an error; it counts loads.
type source struct {
	mu    sync.Mutex
	p     *policy.Policy
	err   error
	loads atomic.Int64
}

func (s *source) ActivePolicy(context.Context, core.WorkspaceID) (*policy.Policy, error) {
	s.loads.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p, s.err
}

func (s *source) set(t *testing.T, src string) {
	t.Helper()
	doc, err := policy.ParseDocument([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.p, s.err = p, nil
	s.mu.Unlock()
}

// conns serves the mail connection with its account, or fails.
type conns struct {
	err  error
	gets atomic.Int64
}

func (c *conns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return nil, c.err
}

func (c *conns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	c.gets.Add(1)
	if c.err != nil {
		return catalog.Connection{}, c.err
	}
	if x != string(mailID) {
		return catalog.Connection{}, kelso.New(problem.NotFound, "")
	}
	return catalog.Connection{Ref: mail, AccountID: account}, nil
}

const rules = `
version: 1
connections: { ` + string(mailID) + `: { shortcut: read-only } }
masking:
  rules:
    - name: bank-mail
      match: { connection: ` + string(mailID) + `, path: "items[*].from.address", value: { glob: "*@bank.example" } }
      action: drop
      unit: item
    - name: own-box
      match: { connection: ` + string(mailID) + `, scope: { mailbox: "me@corp.example" }, detector: { name: ticket, regex: "TCK-[0-9]{6}" } }
      action: withhold
`

func TestForDefaultsAndErrors(t *testing.T) {
	src := &source{err: kelso.New(problem.NotFound, "no active policy")}
	fc := contentcfg.New(contentcfg.Config{Policies: src})
	if _, err := fc.For(t.Context(), wsp, mail); !errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("no active policy: %v", err)
	}
	src.err = errors.New("database down")
	if _, err := fc.For(t.Context(), wsp, mail); err == nil || errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("a policy that can't load must fail closed: %v", err)
	}
	src.set(t, "version: 1\nconnections: { "+string(mailID)+": {} }\n")
	if _, err := fc.For(t.Context(), wsp, mail); !errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("nothing configured: %v", err)
	}
	if _, err := contentcfg.New(contentcfg.Config{}).For(t.Context(), wsp, mail); err == nil || errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("no source: %v", err)
	}
}

func TestForRulesLocksAndMailbox(t *testing.T) {
	src := &source{}
	src.set(t, rules)
	cs := &conns{}
	fc := contentcfg.New(contentcfg.Config{Policies: src, Connections: cs, Issuer: "https://gw.example"})
	c, err := fc.For(t.Context(), wsp, mail)
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://gw.example" {
		t.Errorf("issuer %q: the filter can't tell the gateway's access tokens from other JWTs", c.Issuer)
	}
	if len(c.Rules) != 2 || c.Rules[0].Name != "bank-mail" || !c.Rules[0].AdminOnly {
		t.Fatalf("rules %+v", c.Rules)
	}
	if len(c.Locks) != 0 {
		t.Fatalf("a lock the document doesn't list: %+v", c.Locks)
	}
	if c.Partition["mailbox"] != account {
		t.Fatalf("partition %v", c.Partition)
	}
	// The connection is read per call (its account may be reported later); the policy's selection is cached.
	if _, err := fc.For(t.Context(), wsp, mail); err != nil || cs.gets.Load() != 2 {
		t.Fatalf("gets %d, %v", cs.gets.Load(), err)
	}
	// Failing to read the connection fails closed.
	cs.err = errors.New("database down")
	if _, err := fc.For(t.Context(), wsp, mail); err == nil || errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("connection error: %v", err)
	}
	// A connection the rules don't name gets nothing; a new version is picked up at once.
	other := core.ConnectionRef{ID: "con_otheraaaaaaaaaaaaaaaaaaaa", Label: "home-mail", Connector: "google"}
	if _, err := fc.For(t.Context(), wsp, other); !errors.Is(err, core.ErrNoFilterRules) {
		t.Fatalf("other: %v", err)
	}
	src.set(t, strings.Replace(rules, "connection: "+string(mailID)+", path", "path", 1))
	if c, err := fc.For(t.Context(), wsp, other); err != nil || len(c.Rules) != 1 || c.Partition != nil {
		t.Fatalf("workspace-wide rule: %+v %v", c, err)
	}
}

// A personal connection's setting for sensitive text follows its owner's entry, which leaves the version as it is: the
// change holds for the next call.
func TestForFollowsTheOwnersEntry(t *testing.T) {
	src := &source{}
	src.set(t, "version: 1\nconnections: { "+string(mailID)+": { shortcut: full-access } }\nmasking: { locks: [{ connection: "+string(mailID)+", scope: { mailbox: \"*\" }, never_pass: [otp] }] }\n")
	fc := contentcfg.New(contentcfg.Config{Policies: src, Connections: &conns{}})
	base := src.p
	for _, c := range []struct{ entry, want string }{{"mark", screen.SensitiveMark}, {"hold", ""}, {"mark", screen.SensitiveMark}} {
		e, err := policy.ParsePersonalEntry([]byte(`{"shortcut": "full-access", "sensitive": "` + c.entry + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		eff, errs := base.WithPersonal([]policy.PersonalConnection{{ID: mailID, Label: "work-mail", Connector: "google", Entry: e}})
		if len(errs) > 0 || eff.Hash() != base.Hash() {
			t.Fatalf("%v", errs)
		}
		src.p = eff
		if got, err := fc.For(t.Context(), wsp, mail); err != nil || got.Sensitive != c.want || len(got.Locks) != 1 {
			t.Errorf("%s: %+v %v", c.entry, got, err)
		}
	}
}

// A restricting rule or lock scoped to a mailbox can't be skipped because the connection's account is unknown (not
// reported yet, or no connection store): the call fails closed. A keep scoped so is skipped (it only narrows).
func TestForMailboxUnknownFailsClosed(t *testing.T) {
	src := &source{}
	src.set(t, rules)
	for name, fc := range map[string]*contentcfg.FilterConfig{
		"no account":    contentcfg.New(contentcfg.Config{Policies: src, Connections: noAccount{}}),
		"no connection": contentcfg.New(contentcfg.Config{Policies: src}),
	} {
		if _, err := fc.For(t.Context(), wsp, mail); err == nil || errors.Is(err, core.ErrNoFilterRules) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	src.set(t, strings.Replace(rules, "action: withhold", "action: keep", 1))
	fc := contentcfg.New(contentcfg.Config{Policies: src, Connections: noAccount{}})
	if c, err := fc.For(t.Context(), wsp, mail); err != nil || c.Partition != nil {
		t.Fatalf("a mailbox-scoped keep: %+v %v", c, err)
	}
}

// noAccount serves the mail connection before its account is known.
type noAccount struct{}

func (noAccount) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return nil, nil
}

func (noAccount) Get(context.Context, core.WorkspaceID, string) (catalog.Connection, error) {
	return catalog.Connection{Ref: mail}, nil
}

func TestForConcurrent(t *testing.T) {
	src := &source{}
	src.set(t, rules)
	fc := contentcfg.New(contentcfg.Config{Policies: src, Connections: &conns{}})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				c, err := fc.For(context.Background(), wsp, mail)
				if err != nil || len(c.Rules) != 2 {
					t.Errorf("%d: %v", i, err)
					return
				}
				c.Partition["mailbox"] = "mutated by a caller"
			}
		}()
	}
	wg.Wait()
	if c, _ := fc.For(t.Context(), wsp, mail); c.Partition["mailbox"] != account {
		t.Fatal("a caller's change leaked into the cache")
	}
}

// fieldMaps serves the Gmail list op's field map from the first-party manifest.
type fieldMaps struct{ m *manifest.ContentMap }

func (f fieldMaps) FieldMap(context.Context, core.WorkspaceID, core.OpDef) (*manifest.ContentMap, error) {
	return f.m, nil
}

func gmailListMap(t *testing.T) *manifest.ContentMap {
	t.Helper()
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewFieldMapIndex(&m).FieldMap("google.message.list")
}

const mailOutput = `{"items":[
 {"id":"m1","from":{"name":"Ann","address":"ann@corp.example"},"subject":"Lunch","snippet":"see TCK-123456 today","date":"2026-12-01","labels":["INBOX"]},
 {"id":"m2","from":{"name":"Bank","address":"alerts@bank.example"},"subject":"Your statement","snippet":"balance 100","date":"2026-12-02","labels":["INBOX"]}]}`

// The data rules act on an event exactly as on a call result: the value rule drops the bank's mail from both, and
// the withheld ticket reaches the WithheldStore with a w_ marker.
func TestRulesApplyToCallsAndEventsAlike(t *testing.T) {
	src := &source{}
	src.set(t, rules)
	def := core.OpDef{Connection: mail, Op: core.OpRef{ID: "google.message.list", Version: 1, Kind: "read", Risk: 1,
		Effects: []string{}, Wire: "multi"}, Title: "List messages"}
	withheld := &fakes.Withheld{}
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents,
		Catalog: &fakes.Catalog{Defs: []core.OpDef{def}, Impl: map[string]kit.AnyOp{def.Op.ID: googleOp(t, def.Op.ID)}}, Runtime: &fakes.OpRuntime{Output: json.RawMessage(mailOutput)},
		Policy: &fakes.PolicyEngine{}, Approvals: &fakes.ApprovalService{}, Audit: &fakes.AuditLog{},
		Filter: filter.New(), FieldMaps: fieldMaps{gmailListMap(t)}, Withheld: withheld,
		FilterConfig: contentcfg.New(contentcfg.Config{Policies: src, Connections: &conns{}}),
		Tx:           func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
	})
	if err != nil {
		t.Fatal(err)
	}
	pr := core.Principal{Workspace: wsp, ID: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: "agent", Level: core.LevelStandard,
		Chain:   core.Chain{IDs: []core.PrincipalID{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		Session: "ws_aaaaaaaaaaaaaaaaaaaaaaaaaa", Scopes: []string{core.ScopeOpsRead}}
	call, err := pl.Call(t.Context(), pipeline.CallRequest{Principal: pr, Connection: "work-mail", Op: "google.message.list", Input: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	event, err := pl.ScreenItems(t.Context(), pr, core.SessionRef{}, def, json.RawMessage(mailOutput), pipeline.ScreenOpts{Intake: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"call": string(call.Output), "event": string(event.Output)} {
		for _, gone := range []string{"Your statement", "balance 100", "TCK-123456"} {
			if strings.Contains(out, gone) {
				t.Errorf("%s: %q not removed: %s", name, gone, out)
			}
		}
		if !strings.Contains(out, "[kelso:removed rule:bank-mail]") || !strings.Contains(out, "[kelso:withheld ticket w_") {
			t.Errorf("%s: markers missing: %s", name, out)
		}
	}
	if len(withheld.IDs) != 1 {
		t.Fatalf("the call withheld %d values into the store, want 1", len(withheld.IDs))
	}
	if len(event.Withheld) != 1 || event.Withheld[0].Reason != "ticket" {
		t.Fatalf("the event's withheld values: %+v", event.Withheld)
	}
	same := func(sc *screen.Screening) string {
		b, _ := json.Marshal(sc.Fields)
		return string(b)
	}
	if a, b := withheldIDs.ReplaceAllString(same(call.Screening), "w_*"), withheldIDs.ReplaceAllString(same(&event.Screening), "w_*"); a != b {
		t.Fatalf("screening differs between the call and the event:\n%s\n%s", a, b)
	}
}

// A connection that is renamed while a call runs, its old name given to another one, keeps its rules for the answer: a
// lookup by the name the call started with would find the other connection's, which has none.
func TestRenameDuringACallKeepsTheRules(t *testing.T) {
	src := &source{}
	src.set(t, rules)
	def := core.OpDef{Connection: mail, Op: core.OpRef{ID: "google.message.list", Version: 1, Kind: "read", Risk: 1,
		Effects: []string{}, Wire: "multi"}, Title: "List messages"}
	held := &renamed{conns: &conns{}}
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents,
		Catalog: &fakes.Catalog{Defs: []core.OpDef{def}, Impl: map[string]kit.AnyOp{def.Op.ID: googleOp(t, def.Op.ID)}},
		Runtime: duringCall{&fakes.OpRuntime{Output: json.RawMessage(mailOutput)}, func() { held.now.Store(true) }},
		Policy:  &fakes.PolicyEngine{}, Approvals: &fakes.ApprovalService{}, Audit: &fakes.AuditLog{},
		Filter: filter.New(), FieldMaps: fieldMaps{gmailListMap(t)}, Withheld: &fakes.Withheld{},
		FilterConfig: contentcfg.New(contentcfg.Config{Policies: src, Connections: held}),
		Tx:           func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
	})
	if err != nil {
		t.Fatal(err)
	}
	pr := core.Principal{Workspace: wsp, ID: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: "agent", Level: core.LevelStandard,
		Chain:   core.Chain{IDs: []core.PrincipalID{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		Session: "ws_aaaaaaaaaaaaaaaaaaaaaaaaaa", Scopes: []string{core.ScopeOpsRead}}
	call, err := pl.Call(t.Context(), pipeline.CallRequest{Principal: pr, Connection: "work-mail", Op: "google.message.list", Input: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if !held.now.Load() {
		t.Fatal("nothing was renamed during the call")
	}
	if out := string(call.Output); strings.Contains(out, "Your statement") || strings.Contains(out, "TCK-123456") {
		t.Fatalf("the answer lost its rules: %s", out)
	}
}

// duringCall runs something while a call is at the service.
type duringCall struct {
	core.OpRuntime
	do func()
}

func (d duringCall) Run(ctx context.Context, r core.RunRequest) (core.RunResult, error) {
	d.do()
	return d.OpRuntime.Run(ctx, r)
}

// renamed serves the mail connection under another name once now is set, and another connection under its old one.
type renamed struct {
	*conns
	now atomic.Bool
}

func (r *renamed) Get(ctx context.Context, w core.WorkspaceID, x string) (catalog.Connection, error) {
	if r.now.Load() && x == mail.Label {
		return catalog.Connection{Ref: core.ConnectionRef{ID: "con_otheraaaaaaaaaaaaaaaaaaaaa", Label: mail.Label, Connector: "google"}}, nil
	}
	c, err := r.conns.Get(ctx, w, x)
	if r.now.Load() {
		c.Ref.Label = "home-mail"
	}
	return c, err
}

func googleOp(t *testing.T, id string) kit.AnyOp {
	t.Helper()
	for _, op := range google.Connector().Ops {
		if op.Definition().ID == id {
			return op
		}
	}
	t.Fatalf("no op %s", id)
	return nil
}
