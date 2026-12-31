package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Trusted collaborators (10 Source trust): AuthorPush runs github.repo.collaborator.permission, the GitHub
// connector's trust read op, as the caller's own audited read with purpose trust, for the op whose output is
// screened.

const permURL = "https://api.github.com/repos/acme/api/collaborators/octo/permission"

// permAnswer answers the permission endpoint as GitHub does, with role; status other than 200 fails it.
func permAnswer(status int, role string) func(method, u string) (int, string) {
	return func(method, u string) (int, string) {
		if method != "GET" || u != permURL {
			return 404, `{"message":"Not Found"}`
		}
		if status != 200 {
			return status, `{"message":"Server Error"}`
		}
		perm := map[string]string{"admin": "admin", "maintain": "write", "write": "write", "triage": "read", "read": "read"}[role]
		return 200, `{"permission":"` + perm + `","role_name":"` + role + `","user":{"login":"octo","id":1}}`
	}
}

func TestAuthorPush(t *testing.T) {
	ctx := core.WithCall(context.Background(), "call_tr")
	for role, want := range map[string]bool{"admin": true, "maintain": true, "write": true, "triage": false, "read": false} {
		e := newReadEnv(t, readOpts{answerFn: permAnswer(200, role)})
		got, err := e.rt.AuthorPush(ctx, reader, "con_gh", "github.issue.list", 1, "Acme/API", "Octo")
		if err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", role, got, err, want)
		}
	}

	// The read is decided as the caller's read of the permission op and audited with purpose trust, for the
	// screened op.
	e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "write")})
	if ok, err := e.rt.AuthorPush(ctx, reader, "con_gh", "github.issue.list", 1, "acme/api", "octo"); !ok || err != nil {
		t.Fatalf("push %v %v", ok, err)
	}
	if a := e.authorizedReads(); len(a) != 1 ||
		a[0] != `github.repo.collaborator.permission@1 {"owner":"acme","name":"api","username":"octo"}` {
		t.Fatalf("authorized %v", a)
	}
	s := e.sent(t)
	if len(s) != 1 || s[0].url != permURL || s[0].g.Act.Op != "github.repo.collaborator.permission@1" ||
		s[0].g.Cls.Kind != manifest.KindRead {
		t.Fatalf("sent %+v", s)
	}
	en := e.audit.all()
	if len(en) != 1 || en[0].Event != opruntime.EventRead || en[0].Fields["call"] != "call_tr" {
		t.Fatalf("entries %+v", en)
	}
	read, _ := en[0].Fields["read"].(map[string]any)
	if read["for"] != "github.issue.list@1" || read["purpose"] != opruntime.PurposeTrust ||
		en[0].Fields["op"] != "github.repo.collaborator.permission@1" {
		t.Fatalf("entry %+v", en[0].Fields)
	}
}

// TestAuthorPushFailsClosed: every way the lookup can't answer is an error (the filter's untrusted), and the
// service's text never reaches the caller.
func TestAuthorPushFailsClosed(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		o         readOpts
		p         func(core.Principal) core.Principal
		repo, who string
		sent      bool
	}{
		"server error":  {o: readOpts{answerFn: permAnswer(502, "")}, sent: true},
		"unknown login": {o: readOpts{answerFn: permAnswer(200, "write")}, who: "ghost", sent: true},
		"policy denies": {o: readOpts{answerFn: permAnswer(200, "write"), authorize: func(string, int, json.RawMessage) error {
			return errors.New("denied")
		}}},
		"ceiling leaves the op out": {o: readOpts{answerFn: permAnswer(200, "write"),
			ceiling: &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"github.issue.*"}}}, sent: true},
		"no ops:read": {o: readOpts{answerFn: permAnswer(200, "write")}, p: func(p core.Principal) core.Principal {
			p.Scopes = []string{core.ScopeOpsWrite}
			return p
		}},
		"token constraints": {o: readOpts{answerFn: permAnswer(200, "write")}, p: func(p core.Principal) core.Principal {
			p.Constraints = core.Constraints{Ops: []string{"github.issue.*"}}
			return p
		}},
		"bad repository":     {o: readOpts{answerFn: permAnswer(200, "write")}, repo: "acme"},
		"declared reads off": {o: readOpts{answerFn: permAnswer(200, "write"), noAudit: true}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newReadEnv(t, c.o)
			p := reader
			if c.p != nil {
				p = c.p(p)
			}
			repo, who := "acme/api", "octo"
			if c.repo != "" {
				repo = c.repo
			}
			if c.who != "" {
				who = c.who
			}
			ok, err := e.rt.AuthorPush(ctx, p, "con_gh", "github.issue.list", 1, repo, who)
			if ok || err == nil {
				t.Fatalf("%v %v", ok, err)
			}
			if c.sent != (len(e.router.Requests) > 0) {
				t.Fatalf("%d sent", len(e.router.Requests))
			}
			if strings.Contains(err.Error(), "Server Error") {
				t.Fatalf("service text: %v", err)
			}
		})
	}

	// An op the connector doesn't have: nothing is sent.
	e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "write")})
	if _, err := e.rt.AuthorPush(ctx, reader, "con_gh", "github.nope", 1, "acme/api", "octo"); err == nil {
		t.Fatal("unknown op answered")
	}
}

// TestIntakeAuthorPush: at watch intake the lookup runs for the batch's watch source with the gateway as its actor:
// its grant's chain is the source's root (what the broker's ceiling checks for the source's own polls), no person's
// policy or token decides it, it goes to the source's broker, and its audit entry names the system actor and the
// source.
func TestIntakeAuthorPush(t *testing.T) {
	ctx := context.Background()
	src := core.IntakeSource{ID: "src_1", Root: "usr_src", Broker: "brk_src", Consumer: "app_1", Begun: core.Begun{Stops: 3, Narrowings: 2}}
	refusing, signsFor = &refusal{after: 1000}, nil // only to see who a grant is signed for
	t.Cleanup(func() { refusing = nil })
	e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "maintain"), authorize: func(string, int, json.RawMessage) error {
		return errors.New("no person's policy decides an intake lookup")
	}, ceiling: &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"github.*"}, RootPrincipals: []string{"usr_src"}}})
	e.router.Consumers = grant.ConsumerProtocol
	ok, err := e.rt.IntakeAuthorPush(ctx, "wsp_t", src, "con_gh", "github.issue.list", 1, "acme/api", "octo")
	if !ok || err != nil {
		t.Fatalf("push %v %v", ok, err)
	}
	if a := e.authorizedReads(); len(a) != 0 {
		t.Fatalf("policy asked: %v", a)
	}
	// It has no token, so the numbers the batch began under are all that ties it to the time before a stop or a lowered ceiling.
	if len(signsFor) != 1 || signsFor[0].Workspace != "wsp_t" || signsFor[0].ManagedEpoch != 3 || signsFor[0].ManagedNarrowings != 2 {
		t.Fatalf("signed for %+v", signsFor)
	}
	s := e.sent(t)
	if len(s) != 1 || s[0].url != permURL || s[0].g.Chain.Root != "usr_src" || s[0].g.Aud != "brk_src" ||
		s[0].g.Act.Op != "github.repo.collaborator.permission@1" {
		t.Fatalf("sent %+v", s)
	}
	if c := s[0].g.Act.Consumer; c != "app_1" { // nobody named would be refused after any withdrawal
		t.Fatalf("the lookup is for %q", c)
	}
	en := e.audit.all()
	if len(en) != 1 || en[0].Event != opruntime.EventRead || en[0].Workspace != "wsp_t" {
		t.Fatalf("entries %+v", en)
	}
	read, _ := en[0].Fields["read"].(map[string]any)
	if en[0].Fields["actor"] != "system" || en[0].Fields["source"] != "src_1" || read["purpose"] != opruntime.PurposeTrust ||
		read["for"] != "github.issue.list@1" || read["authorized_by"] != opruntime.AuthorizedByWatchSource {
		t.Fatalf("entry %+v", en[0].Fields)
	}

	// The broker's ceiling still decides: a root it doesn't list, or a ceiling without the op, fails closed, and
	// the latter is told apart (core.PermissionCeilingError) so screening can say why.
	for name, c := range map[string]*brokerlocal.Ceiling{
		"root": {Access: brokerlocal.AccessRead, Ops: []string{"github.*"}, RootPrincipals: []string{"usr_other"}},
		"ops":  {Access: brokerlocal.AccessRead, Ops: []string{"github.issue.*"}},
	} {
		e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "write"), ceiling: c})
		ok, err := e.rt.IntakeAuthorPush(ctx, "wsp_t", src, "con_gh", "github.issue.list", 1, "acme/api", "octo")
		var ce core.PermissionCeilingError
		if ok || err == nil || !errors.As(err, &ce) || ce.Op != "github.repo.collaborator.permission" {
			t.Fatalf("%s: %v %v", name, ok, err)
		}
	}
	// No source: nothing is sent.
	e = newReadEnv(t, readOpts{answerFn: permAnswer(200, "write")})
	if ok, err := e.rt.IntakeAuthorPush(ctx, "wsp_t", core.IntakeSource{}, "con_gh", "github.issue.list", 1, "acme/api", "octo"); ok ||
		err == nil || len(e.router.Requests) != 0 {
		t.Fatalf("without a source: %v %v", ok, err)
	}
}

// A call's lookup the ceiling refuses is told apart too.
func TestAuthorPushCeilingError(t *testing.T) {
	e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "write"),
		ceiling: &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"github.issue.*"}}})
	_, err := e.rt.AuthorPush(context.Background(), reader, "con_gh", "github.issue.list", 1, "acme/api", "octo")
	var ce core.PermissionCeilingError
	if !errors.As(err, &ce) {
		t.Fatalf("%v", err)
	}
	e = newReadEnv(t, readOpts{answerFn: permAnswer(502, "")})
	if _, err := e.rt.AuthorPush(context.Background(), reader, "con_gh", "github.issue.list", 1, "acme/api", "octo"); errors.As(err, &ce) {
		t.Fatalf("server error as a ceiling: %v", err)
	}
}

// Intake lookups have their own declared-read bucket per source root: a busy watch doesn't spend its root's own
// calls' reads, nor the reverse.
func TestIntakeAuthorPushOwnRateBucket(t *testing.T) {
	ctx := context.Background()
	e := newReadEnv(t, readOpts{answerFn: permAnswer(200, "write"), rate: opruntime.ReadRate{PerSecond: 0.001, Burst: 1}})
	if ok, err := e.rt.AuthorPush(ctx, reader, "con_gh", "github.issue.list", 1, "acme/api", "octo"); !ok || err != nil {
		t.Fatalf("call %v %v", ok, err)
	}
	src := core.IntakeSource{ID: "src_1", Root: "usr_a"} // reader's own root
	if ok, err := e.rt.IntakeAuthorPush(ctx, "wsp_t", src, "con_gh", "github.issue.list", 1, "acme/api", "octo"); !ok || err != nil {
		t.Fatalf("intake after the root's call spent its bucket: %v %v", ok, err)
	}
	if ok, err := e.rt.IntakeAuthorPush(ctx, "wsp_t", src, "con_gh", "github.issue.list", 1, "acme/api", "octo"); ok || err == nil {
		t.Fatalf("intake bucket not limited: %v %v", ok, err)
	}
}
