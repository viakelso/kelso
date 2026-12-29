package github

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

type ghRef struct {
	Ref   string `json:"ref"`
	SHA   string `json:"sha"`
	Label string `json:"label"`
	Repo  *struct {
		FullName string `json:"full_name"`
	} `json:"repo"`
}

type ghPull struct {
	ID                 int64    `json:"id"`
	Number             int      `json:"number"`
	Title              string   `json:"title"`
	Body               *string  `json:"body"`
	State              string   `json:"state"`
	Draft              bool     `json:"draft"`
	User               ghUser   `json:"user"`
	AuthorAssociation  string   `json:"author_association"`
	Merged             bool     `json:"merged"`
	Mergeable          *bool    `json:"mergeable"`
	MergeableState     string   `json:"mergeable_state"`
	MergeCommitSHA     *string  `json:"merge_commit_sha"`
	Head               ghRef    `json:"head"`
	Base               ghRef    `json:"base"`
	RequestedReviewers []ghUser `json:"requested_reviewers"`
	Commits            int      `json:"commits"`
	Additions          int      `json:"additions"`
	Deletions          int      `json:"deletions"`
	ChangedFiles       int      `json:"changed_files"`
	HTMLURL            string   `json:"html_url"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
	MergedAt           *string  `json:"merged_at"`
	ClosedAt           *string  `json:"closed_at"`
	AutoMerge          *struct {
		MergeMethod string `json:"merge_method"`
	} `json:"auto_merge"`
}

// Ref is a branch and the commit it points at.
type Ref struct {
	Ref string `json:"ref"`
	SHA string `json:"sha"`
	// Repo is the full name of the branch's repository as GitHub states it; empty when GitHub states none (a
	// deleted fork).
	Repo string `json:"repo,omitempty"`
}

func projectRef(r ghRef) Ref {
	out := Ref{Ref: r.Ref, SHA: r.SHA}
	if r.Repo != nil {
		out.Repo = r.Repo.FullName
	}
	return out
}

// Pull is the projection of a pull request.
type Pull struct {
	// ID is GitHub's id of the pull request (not of its issue): the item identity.
	ID     int64  `json:"id"`
	Repo   string `json:"repo"` // "owner/name" in lower case
	Number int    `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Draft  bool   `json:"draft"`
	Merged bool   `json:"merged"`
	// AutoMerge is set when auto-merge is on: GitHub merges the pull request once its requirements (reviews,
	// checks) are met.
	AutoMerge bool `json:"auto_merge,omitempty"`
	// Mergeable is GitHub's mergeability; absent while GitHub is still computing it.
	Mergeable *bool `json:"mergeable,omitempty"`
	// MergeableState is GitHub's detail (clean, blocked, behind, dirty, unstable…), when it states one.
	MergeableState     string   `json:"mergeable_state,omitempty"`
	Author             string   `json:"author"`
	AuthorAssociation  string   `json:"author_association,omitempty"`
	Head               Ref      `json:"head"`
	Base               Ref      `json:"base"`
	MergeCommitSHA     string   `json:"merge_commit_sha,omitempty"`
	RequestedReviewers []string `json:"requested_reviewers,omitempty" kelso:"view=standard"`
	Commits            int      `json:"commits,omitempty" kelso:"view=standard"`
	ChangedFiles       int      `json:"changed_files,omitempty" kelso:"view=standard"`
	Additions          int      `json:"additions,omitempty" kelso:"view=standard"`
	Deletions          int      `json:"deletions,omitempty" kelso:"view=standard"`
	Body               string   `json:"body,omitempty" kelso:"view=standard"`
	URL                string   `json:"url,omitempty" kelso:"view=full"`
	CreatedAt          string   `json:"created_at,omitempty" kelso:"view=full"`
	UpdatedAt          string   `json:"updated_at,omitempty"`
	MergedAt           string   `json:"merged_at,omitempty" kelso:"view=full"`
	// CI is the head commit's CI state, when the read asked for it (ci: true).
	CI *CIState `json:"ci,omitempty"`
}

func projectPull(p ghPull, repo string) Pull {
	out := Pull{ID: p.ID, Repo: repo, Number: p.Number, Title: p.Title, State: p.State, Draft: p.Draft, Merged: p.Merged, Mergeable: p.Mergeable,
		MergeableState: p.MergeableState, Author: p.User.Login, AuthorAssociation: p.AuthorAssociation,
		Head: projectRef(p.Head), Base: projectRef(p.Base), Commits: p.Commits, ChangedFiles: p.ChangedFiles,
		Additions: p.Additions, Deletions: p.Deletions, URL: p.HTMLURL, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		AutoMerge: p.AutoMerge != nil}
	if p.Body != nil {
		out.Body = *p.Body
	}
	if p.MergeCommitSHA != nil && p.Merged {
		out.MergeCommitSHA = *p.MergeCommitSHA
	}
	if p.MergedAt != nil {
		out.MergedAt = *p.MergedAt
	}
	for _, u := range p.RequestedReviewers {
		out.RequestedReviewers = append(out.RequestedReviewers, u.Login)
	}
	return out
}

// PullSummary is one pull request of a list: the body only with fields=full.
type PullSummary struct {
	ID      int64  `json:"id"`
	Repo    string `json:"repo"`
	Number  int    `json:"number"`
	Title   string `json:"title"`
	State   string `json:"state"`
	Draft   bool   `json:"draft"`
	Author  string `json:"author"`
	HeadRef string `json:"head_ref"`
	HeadSHA string `json:"head_sha"`
	BaseRef string `json:"base_ref"`
	// Merged is set for a merged pull request (state closed).
	Merged    bool   `json:"merged,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=standard"`
	Body      string `json:"body,omitempty" kelso:"view=full"`
	URL       string `json:"url,omitempty" kelso:"view=full"`
}

// --- github.pull.list ---

// PullListIn lists a repository's pull requests.
type PullListIn struct {
	kit.PageInput
	RepoRef
	kit.View
	State string `json:"state,omitempty" kelso:"summary" doc:"open (default), closed or all." jsonschema:"enum=open|closed|all"`
}

// PullList lists a repository's pull requests.
var PullList = kit.Op[PullListIn, kit.Page[PullSummary]]{
	ID: "github.pull.list", Version: 1, Title: "List pull requests", Summary: "List pull requests of {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in PullListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in PullListIn) (kit.Page[PullSummary], error) {
		opts := append(pageQuery(in.PageInput, 30), in.path(), kit.QueryIf("state", in.State))
		resp, err := doRaw(ctx, request(ctx, "GET", "/repos/{owner}/{name}/pulls", opts...))
		if err != nil {
			return kit.Page[PullSummary]{}, err
		}
		var raw []ghPull
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[PullSummary]{}, err
		}
		page := kit.Page[PullSummary]{Items: make([]PullSummary, 0, len(raw)), Complete: true}
		for _, r := range raw {
			page.Items = append(page.Items, summarizePull(projectPull(r, in.full()), r.MergedAt != nil))
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// summarizePull is a pull request as a list shows it. GitHub's list leaves merged out; merged says whether
// merged_at is set.
func summarizePull(p Pull, merged bool) PullSummary {
	return PullSummary{ID: p.ID, Repo: p.Repo, Number: p.Number, Title: p.Title, State: p.State, Draft: p.Draft,
		Author: p.Author, HeadRef: p.Head.Ref, HeadSHA: p.Head.SHA, BaseRef: p.Base.Ref, Merged: p.Merged || merged,
		UpdatedAt: p.UpdatedAt, Body: p.Body, URL: p.URL}
}

// --- github.pull.get ---

// PullIn reads a pull request.
type PullIn struct {
	IssueRef
	kit.View
	CI bool `json:"ci,omitempty" kelso:"summary" doc:"Also read the head commit's CI state: its combined status and check runs, folded into ci (two more requests; github.pull.checks.get lists them)."`
}

// PullGet reads one pull request; with ci it also reads the head commit's statuses and check runs and returns
// their folded state (see checks.go).
var PullGet = kit.Op[PullIn, Pull]{
	ID: "github.pull.get", Version: 1, Title: "Get a pull request", Summary: "Read pull request {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in PullIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in PullIn) (Pull, error) {
		p, err := getPull(ctx, in.IssueRef)
		if err != nil {
			return Pull{}, err
		}
		out := projectPull(p, in.full())
		if in.CI {
			ch, err := readChecks(ctx, in.RepoRef, p.Head.SHA)
			if err != nil {
				return Pull{}, err
			}
			out.CI = &ch.CI
		}
		return out, nil
	},
}

func getPull(ctx kit.Ctx, ref IssueRef) (ghPull, error) {
	var p ghPull
	err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/pulls/{number}", ref.path(ref.Number)), &p)
	return p, err
}

// readPull reads a pull request as a declared read of github.pull.get (kit.Read; the manifest's reads of the
// calling op list it), for what op code decides on: github.pull.merge's plan and pre-merge check.
func readPull(ctx kit.Ctx, ref IssueRef) (Pull, error) {
	var p ghPull
	err := classify(kit.Read(ctx, PullGet.ID, request(ctx, "GET", "/repos/{owner}/{name}/pulls/{number}", ref.path(ref.Number)), &p))
	return projectPull(p, ref.full()), err
}

// previewPull reads a pull request for a preview: github.pull.get itself as a declared op read (kit.ReadOp), so the
// gateway screens what the approver sees as github.pull.get's output (its field map, the connection's data rules).
func previewPull(ctx kit.Ctx, ref IssueRef) (Pull, error) {
	var p Pull
	err := kit.ReadOp(ctx, PullGet.ID, PullIn{IssueRef: ref, View: kit.View{Fields: kit.FieldsStandard}}, &p)
	return p, err
}

// --- github.pull.merge ---

// Merge methods.
const (
	MergeMerge  = "merge"
	MergeSquash = "squash"
	MergeRebase = "rebase"
)

// PullMergeIn merges a pull request at a pinned head into a pinned base.
type PullMergeIn struct {
	IssueRef
	// Base pins the branch the approver agreed to merge into: the author of a pull request can change its base at
	// any time, and GitHub's merge has no base parameter, so the op checks it against a fresh read before merging.
	Base string `json:"base" kelso:"summary,target" doc:"The base branch to merge into, as the pull request names it: the merge is refused if the pull request's base is another branch." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\s\\x00-\\x1f\\x7f~^:?*\\[\\\\]+$"`
	// SHA pins the head commit the approver reviewed: GitHub merges only if the head is still this commit.
	SHA         string `json:"sha" kelso:"summary,target" doc:"The head commit to merge (40 or 64 hex digits): the merge is refused if the head has moved." jsonschema:"pattern=^([0-9a-f]{40}|[0-9a-f]{64})$"`
	MergeMethod string `json:"merge_method,omitempty" kelso:"summary,target" doc:"merge (default), squash or rebase." jsonschema:"enum=merge|squash|rebase"`
	// The commit title and message are free text; they are part of the call's descriptor (and so of the approval)
	// but not bound at the broker for this multi-request op.
	CommitTitle   string `json:"commit_title,omitempty" kelso:"free_text" doc:"Title of the merge or squash commit (GitHub's default when empty)." jsonschema:"maxLength=256"`
	CommitMessage string `json:"commit_message,omitempty" kelso:"free_text" doc:"Message of the merge or squash commit (GitHub's default when empty)." jsonschema:"maxLength=65536"`
}

func (in PullMergeIn) method() string {
	if in.MergeMethod == "" {
		return MergeMerge
	}
	return in.MergeMethod
}

// ghMergeIn is the merge request's body. merge_method is always sent, so the bound body pointers (/sha,
// /merge_method) are always present.
type ghMergeIn struct {
	SHA           string `json:"sha"`
	MergeMethod   string `json:"merge_method"`
	CommitTitle   string `json:"commit_title,omitempty"`
	CommitMessage string `json:"commit_message,omitempty"`
}

// Merged reports a merge.
type Merged struct {
	Merged bool `json:"merged"`
	// Changed is false when the pull request was already merged at the pinned head into the pinned base (nothing was
	// sent).
	Changed bool `json:"changed"`
	// SHA is the merge commit, when GitHub states it.
	SHA string `json:"sha,omitempty"`
}

// Refusals before anything is sent (fixed text).
const (
	msgHeadMoved    = "the pull request's head is no longer the pinned sha"
	msgBaseChanged  = "the pull request's base is no longer the pinned branch"
	msgMergedElse   = "the pull request was merged at another head or into another base"
	msgClosed       = "the pull request is closed"
	msgDraft        = "the pull request is a draft"
	msgNotMergeable = "the pull request is not mergeable"
)

// mergeCheck decides from the pull request's current state whether to merge, do nothing (already merged at the
// pinned head into the pinned base) or refuse.
func mergeCheck(p Pull, in PullMergeIn) (noop bool, refuse *kit.Error) {
	pinned := p.Head.SHA == in.SHA && p.Base.Ref == in.Base
	switch {
	case p.Merged && pinned:
		return true, nil
	case p.Merged:
		return false, conflict(msgMergedElse)
	case p.State != "open":
		return false, conflict(msgClosed)
	case p.Head.SHA != in.SHA:
		return false, conflict(msgHeadMoved)
	case p.Base.Ref != in.Base:
		return false, conflict(msgBaseChanged)
	case p.Draft:
		return false, conflict(msgDraft)
	case p.Mergeable != nil && !*p.Mergeable:
		return false, conflict(msgNotMergeable)
	}
	return false, nil
}

func short(sha string) string { return sha[:min(len(sha), 12)] }

// Display limits for untrusted text in previews, in characters.
const (
	maxPreviewTitle = 160
	maxPreviewRef   = 100
)

// untrusted renders text that someone other than the approver chose (a title, a branch name, a fork's name) for a
// preview: capped, then Go-quoted, so control, format (BiDi, zero-width), line and paragraph separator characters
// show as visible escapes and the text can't pass for the connector's own prose. The approval UI escapes again for
// display (08 Delivery).
func untrusted(s string, maxChars int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if utf8.RuneCountInString(s) > maxChars {
		r := []rune(s)
		s = string(r[:maxChars]) + "…"
	}
	return strconv.Quote(s)
}

// login renders a GitHub login: as is when it has a login's shape, quoted otherwise.
func login(s string) string {
	if validOwner(s) {
		return s
	}
	return untrusted(s, 39)
}

// association renders GitHub's author_association (OWNER, FIRST_TIME_CONTRIBUTOR…) as plain words when it has the
// enum's shape, quoted otherwise.
func association(s string) string {
	if s == "" || len(s) > 40 || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
		return untrusted(s, 40)
	}
	return strings.ToLower(strings.ReplaceAll(s, "_", " "))
}

// headSource describes where the head lives: in the base repository, in a fork, or in a deleted fork.
func headSource(p Pull) string {
	ref := "branch " + untrusted(p.Head.Ref, maxPreviewRef)
	switch {
	case p.Head.Repo == "" && p.Base.Repo != "":
		return ref + " of a deleted fork"
	case p.Head.Repo != "" && p.Base.Repo != "" && !strings.EqualFold(p.Head.Repo, p.Base.Repo):
		return ref + " of the fork " + untrusted(p.Head.Repo, maxPreviewRef) + " (another repository)"
	}
	return ref
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

// mergePreview is what the approver sees: the pull request's number, base and pinned head, its title and branch as
// the author's quoted text, where the head lives (fork marker), the author and the size of the change.
func mergePreview(in PullMergeIn, p Pull) kit.Preview {
	at := in.full() + "#" + strconv.Itoa(in.Number)
	lines := []string{
		"Merge " + at + " into " + untrusted(in.Base, maxPreviewRef) + " by " + in.method() + " at head " + short(in.SHA),
		"Title (the author's text): " + untrusted(p.Title, maxPreviewTitle),
		"From: " + headSource(p),
		"Author: " + login(p.Author),
		"Size: " + plural(p.Commits, "commit") + ", " + plural(p.ChangedFiles, "file") + " changed, +" +
			strconv.Itoa(p.Additions) + " −" + strconv.Itoa(p.Deletions),
	}
	if p.AuthorAssociation != "" {
		lines[3] += " (" + association(p.AuthorAssociation) + ")"
	}
	pv := kit.Preview{
		After:     strings.TrimSpace(in.CommitTitle + "\n\n" + in.CommitMessage),
		RiskNotes: []string{"Irreversible: a merge can only be reverted by a new commit."},
	}
	switch noop, refuse := mergeCheck(p, in); {
	case noop:
		lines[0] = "Already merged: " + at + " into " + untrusted(in.Base, maxPreviewRef) + " at head " + short(in.SHA) +
			"; nothing will be sent."
	case refuse != nil:
		pv.RiskNotes = append(pv.RiskNotes, "Will be refused: "+refuse.Message+" (now: head "+short(p.Head.SHA)+
			", base "+untrusted(p.Base.Ref, maxPreviewRef)+").")
	}
	pv.Text = strings.Join(lines, "\n")
	return pv
}

// PullMerge merges a pull request at the head and into the base the approver reviewed. Its preview reads the pull
// request as github.pull.get (previewPull, screened as that op's output); its run reads it first as a declared read
// of github.pull.get (readPull), so the merge is the only request of the call's plan: one merged at the pinned head
// into the pinned base is a no-op; a moved head, a changed base, a closed or draft pull request and one GitHub
// reports unmergeable are refused before the merge is sent. The merge itself carries the sha, so GitHub refuses it
// if the head moves in between. It is typed only: a raw merge would skip these checks.
var PullMerge = kit.Op[PullMergeIn, Merged]{
	ID: "github.pull.merge", Version: 1, Title: "Merge a pull request",
	Summary: "Merge pull request {owner}/{name}#{number} into {base} at {sha}",
	Targets: writeTargets(repoTargets), RuleFields: func(in PullMergeIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(ctx kit.Ctx, in PullMergeIn) (kit.Preview, error) {
		p, err := previewPull(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		return mergePreview(in, p), nil
	},
	Run: func(ctx kit.Ctx, in PullMergeIn) (Merged, error) {
		p, err := readPull(ctx, in.IssueRef)
		if err != nil {
			return Merged{}, err
		}
		noop, refuse := mergeCheck(p, in)
		if refuse != nil {
			return Merged{}, refuse
		}
		if noop {
			return Merged{Merged: true, SHA: p.MergeCommitSHA}, nil
		}
		body := ghMergeIn{SHA: in.SHA, MergeMethod: in.method(), CommitTitle: in.CommitTitle, CommitMessage: in.CommitMessage}
		var res struct {
			SHA    string `json:"sha"`
			Merged bool   `json:"merged"`
		}
		err = do(ctx, request(ctx, "PUT", "/repos/{owner}/{name}/pulls/{number}/merge", in.path(in.Number), kit.JSON(body)), &res)
		if err != nil {
			return Merged{}, err
		}
		if !res.Merged {
			// GitHub answered 2xx without confirming: the merge may or may not have happened.
			return Merged{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "GitHub did not confirm the merge"}
		}
		return Merged{Merged: true, Changed: true, SHA: res.SHA}, nil
	},
}
