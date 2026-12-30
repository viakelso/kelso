package taint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/inject"
)

// fakePermissions answers push access from a table keyed "repo author"; a missing entry is an error.
type fakePermissions struct {
	mu    sync.Mutex
	push  map[string]bool
	calls []string
	err   error // when set, every lookup fails with it
}

func (f *fakePermissions) AuthorPush(_ context.Context, p core.Principal, con core.ConnectionID, opID string, version int,
	container, author string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, string(p.Workspace)+" "+string(con)+" "+opID+" "+container+" "+author)
	if f.err != nil {
		return false, f.err
	}
	v, ok := f.push[container+" "+author]
	if !ok {
		return false, errors.New("lookup failed")
	}
	return v, nil
}

func (f *fakePermissions) IntakeAuthorPush(_ context.Context, wsp core.WorkspaceID, src core.IntakeSource,
	con core.ConnectionID, opID string, version int, container, author string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "intake "+string(wsp)+" "+string(src.ID)+" "+string(con)+" "+opID+" "+container+" "+author)
	if f.err != nil {
		return false, f.err
	}
	v, ok := f.push[container+" "+author]
	if !ok {
		return false, errors.New("lookup failed")
	}
	return v, nil
}

func (f *fakePermissions) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

// repoIssueMap is issueMap with the item's repository as its scope, as the github manifest maps it.
var repoIssueMap = manifest.ContentMap{
	FreeText: issueMap.FreeText, Authors: issueMap.Authors, Scope: map[string]string{"repo": "items[*].repo"},
}

func issueBy(n int, login, assoc, repo string) string {
	return `{"id":` + strings.Repeat("1", n) + `,"number":` + strings.Repeat("1", n) + `,"title":"Fix it","body":"It breaks.","author":"` +
		login + `","author_association":"` + assoc + `","repo":"` + repo + `","labels":[]}`
}

func asCaller() context.Context {
	return core.WithPrincipal(context.Background(), core.Principal{Workspace: "wsp_1", ID: "usr_1"})
}

// TestCollaboratorPushLookup (10 Source trust): on a repository of a listed owner (acme), a COLLABORATOR is trusted
// only with push access, looked up for the item's own repository (scope.repo) once per repository and author per
// result; a read-only collaborator, a failed lookup and a call without a principal leave the author untrusted. The
// owner and a member of the listed org are trusted without a lookup, NONE never. On a repository whose owner isn't
// listed (a cross-repository result), no association counts and nothing is looked up: an attacker owns their own
// repository and adds their own collaborators.
func TestCollaboratorPushLookup(t *testing.T) {
	perms := &fakePermissions{push: map[string]bool{"acme/api writer": true, "acme/api reader": false,
		"mallory/bait helper": true}}
	f := &Filter{Inner: filter.New(), Settings: Static{collaborators(t, policy.ModeAudit)}, Permissions: perms}
	out := list(issueBy(1, "writer", "COLLABORATOR", "acme/api"), issueBy(2, "reader", "COLLABORATOR", "acme/api"),
		issueBy(3, "member", "MEMBER", "acme/web"), issueBy(4, "ghost", "COLLABORATOR", "acme/api"),
		issueBy(5, "owner", "OWNER", "acme/api"), issueBy(6, "stranger", "NONE", "acme/api"),
		issueBy(7, "writer", "COLLABORATOR", "acme/api"), issueBy(8, "mallory", "OWNER", "mallory/bait"),
		issueBy(9, "helper", "COLLABORATOR", "mallory/bait"))
	op := screen.Op{ID: "github.issue.list", Version: 1}
	_, sc := f.FilterResponse(asCaller(), ghConn(), op, repoIssueMap, out)
	for i, want := range []inject.Level{inject.LevelNone, inject.LevelBase, inject.LevelNone, inject.LevelBase,
		inject.LevelNone, inject.LevelBase, inject.LevelNone, inject.LevelBase, inject.LevelBase} {
		path := "items[" + string(rune('0'+i)) + "].body"
		if got := level(sc, path); got != string(want) {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	// writer (twice in the result), reader, ghost: three lookups, none for the owner, the member, the stranger or
	// anyone on mallory's repository.
	if perms.n() != 3 {
		t.Fatalf("lookups %v", perms.calls)
	}
	for _, c := range perms.calls {
		if strings.Contains(c, "mallory/") {
			t.Errorf("looked up on an unlisted repository: %q", c)
		}
	}

	// Watch intake has no principal: the lookup runs for the batch's watch source, in the batch's workspace, and a
	// collaborator with push is trusted as on a call; one without stays untrusted.
	perms.calls = nil
	intake := core.WithIntakeSource(core.WithScreening(context.Background(), "wsp_1"), core.IntakeSource{ID: "src_1", Root: "usr_1", Broker: "brk_1"})
	_, sc = f.FilterResponse(intake, ghConn(), op, repoIssueMap,
		list(issueBy(1, "writer", "COLLABORATOR", "acme/api"), issueBy(2, "reader", "COLLABORATOR", "acme/api")))
	if level(sc, "items[0].body") != string(inject.LevelNone) || level(sc, "items[1].body") != string(inject.LevelBase) {
		t.Errorf("intake: %+v", sc.Fields)
	}
	if perms.n() != 2 || perms.calls[0] != "intake wsp_1 src_1 con_gh github.issue.list acme/api writer" {
		t.Errorf("intake lookups %v", perms.calls)
	}

	// Neither a principal nor a source: no lookup, and the collaborator is untrusted.
	perms.calls = nil
	_, sc = f.FilterResponse(context.Background(), ghConn(), op, repoIssueMap, list(issueBy(1, "writer", "COLLABORATOR", "acme/api")))
	if level(sc, "items[0].body") != string(inject.LevelBase) || perms.n() != 0 {
		t.Errorf("without a principal: %s, lookups %v", level(sc, "items[0].body"), perms.calls)
	}

	// Without Permissions nobody is looked up: a collaborator is untrusted, the owner still trusted.
	f.Permissions = nil
	_, sc = f.FilterResponse(asCaller(), ghConn(), op, repoIssueMap,
		list(issueBy(1, "writer", "COLLABORATOR", "acme/api"), issueBy(2, "owner", "OWNER", "acme/api")))
	if level(sc, "items[0].body") != string(inject.LevelBase) || level(sc, "items[1].body") != string(inject.LevelNone) {
		t.Errorf("without permissions: %+v", sc.Fields)
	}
}

// TestPermissionCache: answers are kept for the TTL per workspace, connection, chain root, repository and author;
// errors are not kept.
func TestPermissionCache(t *testing.T) {
	clock := fakes.NewClock(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	inner := &fakePermissions{push: map[string]bool{"acme/api writer": true}}
	c := &PermissionCache{Inner: inner, TTL: time.Minute, Clock: clock}
	ctx := context.Background()
	alice := core.Principal{Workspace: "wsp_1", ID: "agt_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_a"}}}
	bob := core.Principal{Workspace: "wsp_1", ID: "agt_b", Chain: core.Chain{IDs: []core.PrincipalID{"usr_b", "agt_b"}}}
	ask := func(p core.Principal, con core.ConnectionID, repo, login string) (bool, error) {
		return c.AuthorPush(ctx, p, con, "github.issue.list", 1, repo, login)
	}
	for range 3 {
		if ok, err := ask(alice, "con_gh", "acme/api", "writer"); !ok || err != nil {
			t.Fatalf("push %v %v", ok, err)
		}
	}
	if inner.n() != 1 {
		t.Fatalf("cached answer asked again: %v", inner.calls)
	}
	if ok, _ := ask(alice, "con_gh", "ACME/API", "Writer"); !ok || inner.n() != 1 {
		t.Fatalf("case: %v", inner.calls)
	}
	if _, err := ask(bob, "con_gh", "acme/api", "writer"); err != nil || inner.n() != 2 {
		t.Fatalf("another person shares the answer: %v", inner.calls)
	}
	if _, err := ask(alice, "con_other", "acme/api", "writer"); err != nil || inner.n() != 3 {
		t.Fatalf("another connection shares the answer: %v", inner.calls)
	}
	for range 2 {
		if ok, err := ask(alice, "con_gh", "acme/api", "ghost"); ok || err == nil {
			t.Fatalf("failed lookup: %v %v", ok, err)
		}
	}
	if inner.n() != 5 {
		t.Fatalf("a failed lookup was kept: %v", inner.calls)
	}
	clock.Advance(time.Minute)
	if _, err := ask(alice, "con_gh", "acme/api", "writer"); err != nil || inner.n() != 6 {
		t.Fatalf("expired answer kept: %v", inner.calls)
	}
	// The permission changed on GitHub: the next answer after the TTL says so.
	inner.mu.Lock()
	inner.push["acme/api writer"] = false
	inner.mu.Unlock()
	clock.Advance(time.Minute)
	if ok, _ := ask(alice, "con_gh", "acme/api", "writer"); ok {
		t.Fatal("removed permission still trusted after the TTL")
	}
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n != 1 {
		t.Fatalf("expired entries kept: %d", n)
	}
}

// TestCollaboratorLookupCeilingNotice: a lookup the broker's ceiling refuses (the connection's ceiling leaves out the
// connector's trust read op) leaves the author untrusted and says so in the screening note, once, naming the op and
// that it is the broker host's ceiling to change; another failure adds no note.
func TestCollaboratorLookupCeilingNotice(t *testing.T) {
	perms := &fakePermissions{err: core.PermissionCeilingError{Op: "github.repo.collaborator.permission"}}
	f := &Filter{Inner: filter.New(), Settings: Static{collaborators(t, policy.ModeAudit)}, Permissions: perms}
	op := screen.Op{ID: "github.issue.list", Version: 1}
	out := list(issueBy(1, "writer", "COLLABORATOR", "acme/api"), issueBy(2, "member", "MEMBER", "acme/api"))
	_, sc := f.FilterResponse(asCaller(), ghConn(), op, repoIssueMap, out)
	if level(sc, "items[0].body") != string(inject.LevelBase) {
		t.Fatalf("refused lookup trusted: %+v", sc.Fields)
	}
	if !strings.Contains(sc.Note, "github.repo.collaborator.permission") || !strings.Contains(sc.Note, "ceiling") ||
		strings.Count(sc.Note, "github.repo.collaborator.permission") != 1 {
		t.Fatalf("note %q", sc.Note)
	}

	perms.err = errors.New("upstream")
	_, sc = f.FilterResponse(asCaller(), ghConn(), op, repoIssueMap, out)
	if strings.Contains(sc.Note, "ceiling") {
		t.Fatalf("note for another failure: %q", sc.Note)
	}
}

// TestPermissionCacheKeys: an answer is kept for the principal that asked (two agents of one person may have different
// policies or token constraints, and the lookup is each one's own read), and intake answers, looked up for a watch
// source with the gateway as actor, are kept apart from any caller's.
func TestPermissionCacheKeys(t *testing.T) {
	inner := &fakePermissions{push: map[string]bool{"acme/api writer": true}}
	c := &PermissionCache{Inner: inner, TTL: time.Minute}
	ctx := context.Background()
	a := core.Principal{Workspace: "wsp_1", ID: "agt_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_a"}}}
	b := core.Principal{Workspace: "wsp_1", ID: "agt_b", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_b"}}}
	for _, p := range []core.Principal{a, b, a, b} {
		if ok, err := c.AuthorPush(ctx, p, "con_gh", "github.issue.list", 1, "acme/api", "writer"); !ok || err != nil {
			t.Fatalf("push %v %v", ok, err)
		}
	}
	if inner.n() != 2 {
		t.Fatalf("one agent's answer decided another's: %v", inner.calls)
	}
	src := core.IntakeSource{ID: "src_1", Root: "usr_a", Broker: "brk_1"}
	for range 2 {
		if ok, err := c.IntakeAuthorPush(ctx, "wsp_1", src, "con_gh", "github.issue.list", 1, "acme/api", "writer"); !ok || err != nil {
			t.Fatalf("intake push %v %v", ok, err)
		}
	}
	if inner.n() != 3 {
		t.Fatalf("intake shares a caller's answer, or isn't kept: %v", inner.calls)
	}
	if _, err := c.IntakeAuthorPush(ctx, "wsp_2", src, "con_gh", "github.issue.list", 1, "acme/api", "writer"); err != nil || inner.n() != 4 {
		t.Fatalf("another workspace shares the answer: %v", inner.calls)
	}
	if _, err := c.IntakeAuthorPush(ctx, "wsp_1", core.IntakeSource{ID: "src_2", Root: "usr_b"}, "con_gh", "github.issue.list", 1,
		"acme/api", "writer"); err != nil || inner.n() != 5 {
		t.Fatalf("another source's root shares the answer: %v", inner.calls)
	}
}

// TestPermissionCacheCeilingWarning: the owner's notice of a lookup the ceiling refused is one log warning per
// workspace and connection per TTL; other failures log nothing.
func TestPermissionCacheCeilingWarning(t *testing.T) {
	var logs bytes.Buffer
	clock := fakes.NewClock(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	inner := &fakePermissions{err: core.PermissionCeilingError{Op: "github.repo.collaborator.permission"}}
	c := &PermissionCache{Inner: inner, TTL: time.Minute, Clock: clock, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	p := core.Principal{Workspace: "wsp_1", ID: "usr_1"}
	for _, who := range []string{"a", "b", "c"} {
		if _, err := c.AuthorPush(context.Background(), p, "con_gh", "github.issue.list", 1, "acme/api", who); err == nil {
			t.Fatal("refused lookup answered")
		}
	}
	if n := strings.Count(logs.String(), "github.repo.collaborator.permission"); n != 1 {
		t.Fatalf("%d warnings: %s", n, logs.String())
	}
	clock.Advance(time.Minute)
	_, _ = c.AuthorPush(context.Background(), p, "con_gh", "github.issue.list", 1, "acme/api", "a")
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Fatalf("%d warnings after the TTL: %s", n, logs.String())
	}
	inner.err = errors.New("upstream")
	clock.Advance(time.Minute)
	_, _ = c.AuthorPush(context.Background(), p, "con_gh", "github.issue.list", 1, "acme/api", "a")
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Fatalf("warning for another failure: %s", logs.String())
	}
}
