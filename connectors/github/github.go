// Package github is the GitHub connector's Go side (09 Connectors): typed ops on connectors/kit, and its
// watch kinds (watch.go).
// Its manifest is api/manifests/github/v1.yaml; the gateway and the broker load the generated JSON from there, and
// the broker enforces its routes and fence without trusting this code.
//
// Ops:
//
//	github.user.get              the account the credential belongs to (and its token scopes and expiry)
//	github.repo.list, .get       repositories
//	github.repo.delete           delete a repository: a floor op (destructive, irreversible), typed only
//	github.issue.list, .get      issues (pull requests appear as issues of kind "pr")
//	github.issue.create          open an issue
//	github.issue.comment.list    comments on an issue or pull request
//	github.issue.comment.create  comment on an issue or pull request
//	github.pull.list, .get       pull requests
//	github.pull.merge            merge a pull request at the reviewed head sha: a floor op (irreversible)
//
// Reviews, notifications and the common writes on issues:
//
//	github.pull.review.list               reviews of a pull request
//	github.notification.list              the account's notification threads (no owner or repository targets)
//	github.issue.close, .reopen           close (completed, not_planned) or reopen an issue or pull request
//	github.issue.label.add, .remove       labels; a label that doesn't exist is created by add
//	github.issue.assignee.add, .remove    assignees; remove is GitHub's DELETE with a body (delete_body)
//	github.issue.reaction.create          react to an issue or pull request
//	github.issue.comment.reaction.create  react to a comment
//
// Search across repositories, CI state and reviewing:
//
//	github.search.issues         the account's issues and pull requests across repositories (search.go): fixed
//	                             qualifiers only (involves, review-requested, author, assignee = the account; state;
//	                             type; updated since), no free query string; no targets, like the notification list;
//	                             explicit (no preset allows it) and outside github.issue.*, so issue globs don't reach it
//	github.pull.checks.get       a pull request head's CI state: combined status and check runs, folded (checks.go);
//	                             github.pull.get with ci: true returns the folded state in its view
//	github.pull.review.create    request changes or comment at a pinned head (commit_id); refused before sending if
//	                             the head moved; event is a target
//	github.pull.approve          approve at a pinned head: a floor op (security effect), typed only, like the merge
//
// Sub-issues; reads only:
//
//	github.issue.sub_issue.list  an issue's sub-issues (each names its own repository)
//	github.issue.parent.get      an issue's parent issue
//
// Links between items; a read over GraphQL with its query pinned:
//
//	github.pull.closing_issue.list  the issues a pull request closes when it merges (closingIssuesReferences)
//
// Long reads (39-long-reads.md):
//
//	github.repo.activity.list    everything written or changed in a repository since a time, page by page
//
// Issue reads and lists carry parent (the parent's repo and number) and sub_issues (GitHub's sub_issues_summary:
// total, completed, percent_completed). Adding and removing sub-issues (POST .../sub_issues, DELETE .../sub_issue)
// are not ops yet: they take the child's numeric id, which needs a declared read of the child and a target for its
// repository.
//
// A pull request's number works for every issue write (GitHub treats each pull request as an issue), which is how
// a comment, a label or a close reaches a pull request. Closing and reopening are writes with their risk tier, never
// reads. Nothing before the policy decision can tell a pull request's number from an issue's (Describe sends no
// request, and the number space is shared), and an issue write covers no write on pull requests, so a rule written for
// those doesn't cover closing, labelling, assigning or reacting to a pull request through github.issue.*: a policy that
// guards pull requests must name those github.issue.* writes too (github.issue.* with the same targets.repo). Routing
// the writes through pull rules needs a Describe-time read.
//
// Labels, assignments and state changes can start a repository's automation (label-gated workflows, bot accounts,
// issues: closed workflows), so labels (label.add, label.remove) and assignees are policy targets: rules can allow
// or deny specific ones (targets.labels, targets.label, targets.assignees).
//
// Items. Read ops declare their item identity in the manifest: GitHub's numeric id (a notification thread's
// string id), which is unique across GitHub and survives renames; issue numbers are unique only per repository.
// Outputs carry it as id, and every issue, pull request, comment, review and notification names its repository as
// repo ("owner/name", lower case), which the field maps' scope entries point at, so data rules and locks scoped to a
// repository apply to events as to calls.
//
// Watch kinds: github.issue.changed, github.pull.changed and github.notification.received; see watch.go.
// A repository is named by two inputs, owner and name, which are also the route placeholders, so an approval's
// bind covers exactly the route parameters the broker checks. Ops that take a repository also carry the computed
// target "repo" = "owner/name": policies match targets.repo: ["acme/api"] (07 Rules).
//
// Canonical form. GitHub compares owners and names without case, so the canonical form is lower case, and the
// inputs accept only that form: the arguments (Described.Args), the targets, the route parameters the broker sees
// (and its partition check on owner) and the request all carry the same value, and a mixed-case alias can't slip
// past a rule. The canonicalisers (CanonicalOwner, CanonicalName, CanonicalRepo) accept any case, so the policy
// store can canonicalise rule values with kit.Canonicalizers when a policy is saved; a rule value in another case
// would otherwise never match. Policy authors should match targets.*, not args.*.
//
// Targets are names, and for writes also the repository's id. A renamed or transferred repository keeps
// redirecting its old name on GitHub, but the broker follows no redirects and the connector maps the redirect to
// not_found ("moved"), so the old name reaches nothing; a rule written for the old name, however, no longer matches
// the new one. So every write that takes a repository carries the implied target repo_id, GitHub's numeric id, which
// survives renames and transfers: its canonicaliser (RepoIDLookup) resolves owner/name with a declared read of
// github.repo.get (09 Declared reads) before the policy decision, and the writes list that read op in
// their manifest reads. A rule on targets.repo_id: ["1296269"] holds for the repository under any name it has had;
// rule values must be ids (a name has no offline form and is refused when the policy is saved). The lookup binds
// the targets to the repository GitHub answers for: its answer must be the asked owner/name (in canonical case),
// an old name (a redirect) or a failed or refused lookup refuses the call with target_unresolved, never matches as
// written, and the gateway describes an approved call again before it runs and refuses it (conflict) if the name
// now resolves to another repository. The lookup is decided by policy as the caller's own github.repo.get: a
// caller that may not read the repository can't write to it either.
//
// The binding is not complete: the write still addresses /repos/{owner}/{name}/..., so a name moved to another
// repository between the lookup and the request (milliseconds for an allowed call; after the second Describe for an
// approved one) reaches a repository the policy didn't decide on. Moving names takes admin rights on both
// repositories and kelso has no rename op; addressing writes as /repositories/{id}/... would close the window.
//
// Reads carry no repo_id: a read op declares no reads, so nothing resolves an id before its decision. A rule on
// targets.repo_id therefore matches a read's missing target as "all values" (07 Matchers): a deny holds for every
// github read it is not scoped away from (op.kind: write, or op ids), an allow holds for none. Write repository
// rules for reads with targets.repo, and keep repo_id rules on writes.
//
// Partitions (manifest partitions.field = owner) constrain only ops that take an owner: github.user.get,
// github.repo.list and github.notification.list take none. For the notification list (and its watch kind) this
// means: it has no targets, so a policy that allows by owner or repository doesn't allow it (07: a target rule
// fails closed) and a repository deny does hold; allowing it shows the notification titles of every repository the
// account follows; repo-scoped data rules and locks apply to its items through the field map's scope.repo, and a
// thread without a valid repository is withheld (the op drops it, the watch kind skips it), so no item escapes them.
//
// Op code never sees a credential and has no HTTP client: every request goes through kit.Ctx. Service errors come
// back as *kit.Error, refined for GitHub's own shapes (secondary rate limits, unmergeable pull requests) by
// classify; messages are the kit's capped and scrubbed service text, never request or response bodies.
//
// # Tests
//
// The tests cover the catalog with risks, effects and idempotency (TestCatalog), error classes for primary and
// secondary rate limits, forbidden, validation and conflicts (TestErrorFor), login, token scopes and expiry
// (TestUserScopesAndExpiry), the merge rules: pinned head sha, refusals before sending, no-op once merged
// (TestMergeRefusesBeforeSending), a preview writes nothing (TestPreviewsWriteNothing), writes reaching the service
// (TestWritesReachTheFake), and the fake's rate limits seen through an op (TestSecondaryRateLimitFromTheService). The
// golden cases of TestConformance cover each op's requests and projections.
//
// The ops and watch kinds follow designs 23 and 09, with goldens for each op and preview (TestConformance), the watch
// kinds against the manifest (TestWatchKindsMatchTheManifest), canonical arguments (TestWatchCanonicalize,
// TestWatchArgsDescribeTheOp), normaliser goldens on fixture pages (TestNormalizeGolden), the fake polled under its
// change script with the latency probe (TestWatchesAgainstTheFake), and fuzz targets for the normalisers
// (FuzzNormalize).
//
// Not in the catalog yet: requesting reviewers, review comments on the diff, files, comment update and delete, the
// GraphQL status reads, GitHub Enterprise Server and data-residency hosts (the manifest has no config), and GitHub
// App user tokens with rotating refresh tokens (the OAuth variant is an OAuth app, whose tokens don't expire).
package github

import (
	"errors"
	"maps"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "github"
	Major = 1
)

// APIVersion is the GitHub REST API version every request asks for.
const APIVersion = "2022-11-28"

// Connector returns the GitHub connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: Watches(), Trust: &Trust}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		UserGet,
		RepoList, RepoGet,
		LinkResolve,               // the place a pasted link names (1.22.0, link_resolve.go)
		CollaboratorPermissionGet, // trusted collaborators (1.10.0, trust.go)
		RepoDelete,
		IssueList, IssueGet,
		SubIssueList, IssueParentGet, // sub-issues (1.9.0, issue.go)
		IssueCreate,
		IssueCommentList, IssueCommentCreate,
		PullList, PullGet,
		PullClosingIssueList, // links between items (1.11.0, links.go)
		PullReviewList,
		RepoActivityList, // everything written in a repository since a time (activity.go)
		NotificationList,
		MilestoneGet, // field updates name a milestone by its title (1.13.0, update.go)
		AssigneeGet,  // field updates check new assignees (1.13.0, update.go)
		IssueClose, IssueReopen, IssueUpdate, IssueLabelAdd, IssueLabelRemove, IssueAssigneeAdd, IssueAssigneeRemove,
		IssueReactionCreate, CommentReactionCreate,
		PullMerge,
		SearchIssues, PullChecksGet, PullReviewCreate, PullApprove,
		ReleaseAssetGet, ReleaseAssetDownload, FileGet, FileDownload, // file downloads (download.go)
		ReleaseAssetUpload, FilePut, // file uploads (upload.go)
	}
}

// --- inputs shared by ops ---

// RepoRef names a repository. Both fields are route placeholders and policy targets.
type RepoRef struct {
	Owner string `json:"owner" kelso:"summary,target" doc:"Repository owner: a user or organisation login, in lower case." jsonschema:"minLength=1,maxLength=39,pattern=^[a-z0-9][a-z0-9-]*$"`
	Name  string `json:"name" kelso:"summary,target" doc:"Repository name without the owner, in lower case." jsonschema:"minLength=1,maxLength=100,pattern=^[a-z0-9._-]*[a-z0-9_-][a-z0-9._-]*$"`
}

// ruleFields returns the computed target repo ("owner/name").
func (r RepoRef) ruleFields() map[string][]string {
	return map[string][]string{"repo": {r.Owner + "/" + r.Name}}
}

// path is the request option that fills {owner} and {name}.
func (r RepoRef) path(more ...any) kit.RequestOption {
	return kit.Path(append([]any{r.Owner, r.Name}, more...)...)
}

// full is "owner/name" as given.
func (r RepoRef) full() string { return r.Owner + "/" + r.Name }

// --- targets ---

// errBadTarget refuses a target value that is not a GitHub owner, name or owner/name.
var errBadTarget = errors.New("github: not a repository target")

// CanonicalOwner canonicalises an owner login: GitHub logins compare case-insensitively.
func CanonicalOwner(_ kit.Ctx, v string) (string, error) {
	if !validOwner(v) {
		return "", errBadTarget
	}
	return strings.ToLower(v), nil
}

// CanonicalName canonicalises a repository name: GitHub repository names compare case-insensitively.
func CanonicalName(_ kit.Ctx, v string) (string, error) {
	if !validName(v) {
		return "", errBadTarget
	}
	return strings.ToLower(v), nil
}

// CanonicalRepo canonicalises "owner/name".
func CanonicalRepo(ctx kit.Ctx, v string) (string, error) {
	owner, name, ok := strings.Cut(v, "/")
	if !ok {
		return "", errBadTarget
	}
	o, err := CanonicalOwner(ctx, owner)
	if err != nil {
		return "", err
	}
	n, err := CanonicalName(ctx, name)
	if err != nil {
		return "", err
	}
	return o + "/" + n, nil
}

// validOwner mirrors the owner input pattern: 1..39 of [A-Za-z0-9-], not starting with "-".
func validOwner(s string) bool {
	if s == "" || len(s) > 39 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && c != '-' {
			return false
		}
	}
	return true
}

// validName mirrors the name input pattern: 1..100 of [A-Za-z0-9._-], not only dots.
func validName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	dotsOnly := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !alnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
		if c != '.' {
			dotsOnly = false
		}
	}
	return !dotsOnly
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// repoTargets canonicalise the targets of ops that take a RepoRef.
var repoTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo}

// --- requests ---

// request builds a request with GitHub's media type and API version.
func request(ctx kit.Ctx, method, path string, opts ...kit.RequestOption) *kit.Request {
	opts = append(opts, kit.Header("Accept", "application/vnd.github+json"), kit.Header("X-GitHub-Api-Version", APIVersion))
	return ctx.Request(method, path, opts...)
}

// do sends a request and decodes the JSON answer into out; service errors are refined for GitHub.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	return classify(ctx.Do(req, out))
}

// doRaw sends a request without decoding (op code reads headers such as Link); service errors are refined.
func doRaw(ctx kit.Ctx, req *kit.Request) (*kit.Response, error) {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return nil, classify(err)
	}
	return resp, nil
}

// decode decodes a DoRaw response (non-2xx statuses become refined *kit.Error).
func decode(ctx kit.Ctx, resp *kit.Response, out any) error {
	return classify(kit.Decode(ctx, resp, out))
}

// nextPage returns GitHub's next page number from a Link header, or "".
func nextPage(resp *kit.Response) string {
	q, ok := kit.LinkNext(resp.Header)
	if !ok {
		return ""
	}
	p := q.Get("page")
	if p == "" || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
		return ""
	}
	return p
}

// pageQuery is the per_page and page query of a list request.
func pageQuery(in kit.PageInput, def int) []kit.RequestOption {
	return []kit.RequestOption{kit.Query("per_page", kit.Limit(in.Limit, def, 100)), kit.QueryIf("page", in.Cursor)}
}

// conflict is a refusal before anything is sent (Status 0): the state on GitHub doesn't allow the write as asked.
// The message is fixed text.
func conflict(msg string) *kit.Error {
	return &kit.Error{Class: kit.ErrConflict, Message: msg}
}

// untrustedList renders a list of short texts someone chose (label names) for a preview: each quoted by untrusted.
func untrustedList(items []string, maxChars int) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = untrusted(s, maxChars)
	}
	return strings.Join(out, ", ")
}

// logins renders a list of GitHub logins for a preview (login quotes anything without a login's shape).
func logins(items []string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = login(s)
	}
	return strings.Join(out, ", ")
}

// repoFromURL returns "owner/name" in lower case from a GitHub REST URL of a repository or of something in one
// ("https://api.github.com/repos/{owner}/{name}[/…]"), or "" when the URL has another shape. Only the path is read:
// the host is GitHub's to choose (an Enterprise host has another).
func repoFromURL(u string) string {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		return ""
	}
	_, path, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	if p, ok := strings.CutPrefix(path, "api/v3/"); ok { // GitHub Enterprise Server's REST base
		path = p
	}
	parts := strings.SplitN(path, "/", 4)
	if len(parts) < 3 || parts[0] != "repos" || !validOwner(parts[1]) || !validName(parts[2]) {
		return ""
	}
	return strings.ToLower(parts[1] + "/" + parts[2])
}

// canonicalFullName returns "owner/name" in lower case when s has that shape, else "".
func canonicalFullName(s string) string {
	c, err := CanonicalRepo(nil, s)
	if err != nil {
		return ""
	}
	return c
}

// CanonicalRepoID canonicalises a numeric repository id, the rename-proof name of a repository (GitHub keeps the id
// through renames and transfers): decimal digits without a leading zero, at most 2^53. A name is refused.
func CanonicalRepoID(_ kit.Ctx, v string) (string, error) {
	if v == "" || len(v) > 16 || v[0] == '0' || strings.Trim(v, "0123456789") != "" {
		return "", errBadTarget
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n > 1<<53 {
		return "", errBadTarget
	}
	return v, nil
}

// errRepoMoved refuses a lookup that GitHub answered for another repository than the one asked for.
var errRepoMoved = &kit.CallError{Code: problem.TargetUnresolved, Reason: "the repository answered under another name; use its current owner and name"}

// RepoIDLookup is the canonicaliser of the implied target repo_id of writes. An id is canonicalised as such
// (CanonicalRepoID: rule values, and idempotence); "owner/name" is resolved to the repository's id with a declared
// read of github.repo.get, which the calling op lists in its manifest reads. The answer must name the same
// repository (its full name in canonical case), so a lookup GitHub answers for another repository is refused; so
// are a redirect (an old name: not_found), a failed or refused read, and a Ctx that sends no declared reads (the
// policy compiler's offline Ctx: a rule value must be an id).
func RepoIDLookup(ctx kit.Ctx, v string) (string, error) {
	if id, err := CanonicalRepoID(ctx, v); err == nil {
		return id, nil
	}
	full, err := CanonicalRepo(ctx, v)
	if err != nil {
		return "", err
	}
	if _, ok := ctx.(kit.Reader); !ok {
		return "", kit.ErrNoReader
	}
	owner, name, _ := strings.Cut(full, "/")
	var r ghRepo
	ref := RepoRef{Owner: owner, Name: name}
	if err := classify(kit.Read(ctx, RepoGet.ID, request(ctx, "GET", "/repos/{owner}/{name}", ref.path()), &r)); err != nil {
		return "", err
	}
	if canonicalFullName(r.FullName) != full || r.ID <= 0 {
		return "", errRepoMoved
	}
	return CanonicalRepoID(ctx, strconv.FormatInt(r.ID, 10))
}

// writeTargets adds the implied target repo_id (RepoIDLookup) to a write's target canonicalisers.
func writeTargets(t kit.Targets) kit.Targets {
	out := maps.Clone(t)
	out["repo_id"] = RepoIDLookup
	return out
}

// writeRuleFields are a write's computed targets: repo ("owner/name") and repo_id, the same name resolved to the
// repository's id by RepoIDLookup.
func (r RepoRef) writeRuleFields() map[string][]string {
	return map[string][]string{"repo": {r.full()}, "repo_id": {r.full()}}
}
