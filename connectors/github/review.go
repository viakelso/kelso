package github

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

type ghReview struct {
	ID                int64  `json:"id"`
	User              ghUser `json:"user"`
	AuthorAssociation string `json:"author_association"`
	State             string `json:"state"`
	Body              string `json:"body"`
	CommitID          string `json:"commit_id"`
	HTMLURL           string `json:"html_url"`
	SubmittedAt       string `json:"submitted_at"`
}

// Review is the projection of a pull request review.
type Review struct {
	ID                int64  `json:"id"`
	Repo              string `json:"repo"` // "owner/name" in lower case
	Author            string `json:"author"`
	AuthorAssociation string `json:"author_association,omitempty"`
	// State is APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING (the caller's own draft).
	State       string `json:"state"`
	Body        string `json:"body,omitempty"`
	SubmittedAt string `json:"submitted_at,omitempty"`
	CommitID    string `json:"commit_id,omitempty" kelso:"view=standard"`
	URL         string `json:"url,omitempty" kelso:"view=full"`
}

// PullReviewListIn lists a pull request's reviews.
type PullReviewListIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// PullReviewList lists a pull request's reviews, oldest first. Review comments on the diff are not included.
var PullReviewList = kit.Op[PullReviewListIn, kit.Page[Review]]{
	ID: "github.pull.review.list", Version: 1, Title: "List reviews of a pull request",
	Summary: "List reviews of {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in PullReviewListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in PullReviewListIn) (kit.Page[Review], error) {
		opts := append(pageQuery(in.PageInput, 30), in.path(in.Number))
		resp, err := doRaw(ctx, request(ctx, "GET", "/repos/{owner}/{name}/pulls/{number}/reviews", opts...))
		if err != nil {
			return kit.Page[Review]{}, err
		}
		var raw []ghReview
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[Review]{}, err
		}
		page := kit.Page[Review]{Items: make([]Review, 0, len(raw)), Complete: true}
		for _, r := range raw {
			page.Items = append(page.Items, Review{ID: r.ID, Repo: in.full(), Author: r.User.Login,
				AuthorAssociation: r.AuthorAssociation, State: r.State, Body: r.Body, SubmittedAt: r.SubmittedAt,
				CommitID: r.CommitID, URL: r.HTMLURL})
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// --- github.pull.review.create and github.pull.approve ---
//
// A review is a comment or a request for changes (github.pull.review.create, risk 3) or an approval
// (github.pull.approve, a floor op). An approval is what a repository's required reviews count, and with
// auto-merge on it can merge the pull request at once, so it gets the merge's treatment: the security effect puts
// it under the floor (a human decides, with a passkey, never a reviewer agent), and it is typed only.
//
// Both pin the head the approver saw (commit_id): the run reads the pull request as a declared read of
// github.pull.get and refuses before sending if the head is no longer commit_id. A push between that read and the
// review's POST is a small window the check can't close: GitHub then records the review on commit_id (any commit of
// the pull request), and a repository that doesn't dismiss stale approvals counts an approval for the new head too.

// Review events.
const (
	EventApprove        = "APPROVE"
	EventRequestChanges = "REQUEST_CHANGES"
	EventComment        = "COMMENT"
)

// PullReviewCreateIn submits a comment or a request for changes on a pull request at a pinned head.
type PullReviewCreateIn struct {
	IssueRef
	Event string `json:"event" kelso:"summary,target" doc:"REQUEST_CHANGES or COMMENT (an approval is github.pull.approve)." jsonschema:"enum=REQUEST_CHANGES|COMMENT"`
	// CommitID pins the head the approver reviewed: the op refuses if the head has moved before sending, and GitHub
	// records the review on this commit.
	CommitID string `json:"commit_id" kelso:"summary,target" doc:"The pull request's head commit the review is for (40 or 64 hex digits): the review is refused if the head has moved." jsonschema:"pattern=^([0-9a-f]{40}|[0-9a-f]{64})$"`
	Body     string `json:"body" kelso:"free_text" doc:"Review text (Markdown)." jsonschema:"minLength=1,maxLength=65536"`
}

// PullApproveIn approves a pull request at a pinned head.
type PullApproveIn struct {
	IssueRef
	// CommitID pins the head the approver reviewed (see PullReviewCreateIn).
	CommitID string `json:"commit_id" kelso:"summary,target" doc:"The pull request's head commit to approve (40 or 64 hex digits): the approval is refused if the head has moved." jsonschema:"pattern=^([0-9a-f]{40}|[0-9a-f]{64})$"`
	Body     string `json:"body,omitempty" kelso:"free_text" doc:"Approval text (Markdown), optional." jsonschema:"maxLength=65536"`
}

// ghReviewIn is the review request's body. commit_id and event are always sent, so the bound body members are
// always present.
type ghReviewIn struct {
	CommitID string `json:"commit_id"`
	Event    string `json:"event"`
	Body     string `json:"body,omitempty"`
}

// errReviewBody: GitHub refuses a REQUEST_CHANGES or COMMENT review without a body; the op refuses it before
// anything is read or sent (the schema already requires one; text of only spaces is refused here).
var errReviewBody = &kit.CallError{Code: problem.InvalidInput, Reason: "a REQUEST_CHANGES or COMMENT review needs a body"}

func (in PullReviewCreateIn) check() error {
	if in.Event != EventRequestChanges && in.Event != EventComment {
		return &kit.CallError{Code: problem.InvalidInput, Reason: "an approval is github.pull.approve"}
	}
	if strings.TrimSpace(in.Body) == "" {
		return errReviewBody
	}
	return nil
}

// reviewVerb is the preview's first words for an event.
func reviewVerb(event string) string {
	switch event {
	case EventApprove:
		return "Approve"
	case EventRequestChanges:
		return "Request changes on"
	}
	return "Comment in a review of"
}

// reviewPreview is what the approver sees: the event, the pull request and the pinned head, its title and branch
// as the author's quoted text, the author, where the head lives (fork marker), the size of the change, its draft
// and auto-merge state, and the review text.
func reviewPreview(ref IssueRef, event, commitID, body string, p Pull) kit.Preview {
	lines := []string{
		reviewVerb(event) + " pull request " + ref.at() + " at head " + short(commitID),
		"Title (the author's text): " + untrusted(p.Title, maxPreviewTitle),
		"From: " + headSource(p) + " into " + untrusted(p.Base.Ref, maxPreviewRef),
		"Author: " + login(p.Author),
		"Size: " + plural(p.Commits, "commit") + ", " + plural(p.ChangedFiles, "file") + " changed, +" +
			strconv.Itoa(p.Additions) + " −" + strconv.Itoa(p.Deletions),
	}
	if p.AuthorAssociation != "" {
		lines[3] += " (" + association(p.AuthorAssociation) + ")"
	}
	if p.Draft {
		lines = append(lines, "Draft: yes")
	}
	if p.AutoMerge {
		lines = append(lines, "Auto-merge: on")
	}
	pv := kit.Preview{After: body,
		RiskNotes: []string{"Visible to everyone who can read the repository; GitHub notifies the author and the reviewers."}}
	if event == EventApprove {
		pv.RiskNotes = append(pv.RiskNotes, "An approval can satisfy the repository's required reviews and let the pull request be merged.")
		if p.AutoMerge {
			pv.RiskNotes = append(pv.RiskNotes, "Auto-merge is on: approving may merge the pull request now.")
		}
	}
	switch {
	case p.Head.SHA != commitID:
		pv.RiskNotes = append(pv.RiskNotes, "Will be refused: "+msgHeadMoved+" (now: head "+short(p.Head.SHA)+").")
	case p.Merged:
		pv.RiskNotes = append(pv.RiskNotes, "The pull request is already merged.")
	case p.State != "open":
		pv.RiskNotes = append(pv.RiskNotes, "The pull request is closed.")
	}
	pv.Text = strings.Join(lines, "\n")
	return pv
}

// submitReview reads the pull request (a declared read of github.pull.get), refuses a moved head before sending,
// and submits the review.
func submitReview(ctx kit.Ctx, ref IssueRef, event, commitID, body string) (Review, error) {
	p, err := readPull(ctx, ref)
	if err != nil {
		return Review{}, err
	}
	if p.Head.SHA != commitID {
		return Review{}, conflict(msgHeadMoved)
	}
	var r ghReview
	in := ghReviewIn{CommitID: commitID, Event: event, Body: body}
	err = do(ctx, request(ctx, "POST", "/repos/{owner}/{name}/pulls/{number}/reviews", ref.path(ref.Number), kit.JSON(in)), &r)
	if err != nil {
		return Review{}, err
	}
	return Review{ID: r.ID, Repo: ref.full(), Author: r.User.Login, AuthorAssociation: r.AuthorAssociation, State: r.State,
		Body: r.Body, SubmittedAt: r.SubmittedAt, CommitID: r.CommitID, URL: r.HTMLURL}, nil
}

// PullReviewCreate submits a review of a pull request that is a request for changes or a comment, at a pinned head.
// Its preview reads the pull request as github.pull.get (screened as that op's output); its run reads it first as
// a declared read of github.pull.get and refuses before sending if the head moved (see the window above). GitHub
// refuses a request for changes by the pull request's own author. Review comments on the diff are not part of this
// op. Approvals are github.pull.approve.
var PullReviewCreate = kit.Op[PullReviewCreateIn, Review]{
	ID: "github.pull.review.create", Version: 1, Title: "Comment on or request changes to a pull request",
	Summary: "{event} on pull request {owner}/{name}#{number} at {commit_id}",
	Targets: writeTargets(repoTargets), RuleFields: func(in PullReviewCreateIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(ctx kit.Ctx, in PullReviewCreateIn) (kit.Preview, error) {
		if err := in.check(); err != nil {
			return kit.Preview{}, err
		}
		p, err := previewPull(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		return reviewPreview(in.IssueRef, in.Event, in.CommitID, in.Body, p), nil
	},
	Run: func(ctx kit.Ctx, in PullReviewCreateIn) (Review, error) {
		if err := in.check(); err != nil {
			return Review{}, err
		}
		return submitReview(ctx, in.IssueRef, in.Event, in.CommitID, in.Body)
	},
}

// PullApprove approves a pull request at a pinned head: a floor op (security effect), so only a human decides it,
// with a passkey, as for github.pull.merge. Its preview shows the pull request, the size of the change, whether it
// is a draft and whether auto-merge is on (an approval may then merge it at once); its run refuses a moved head
// before sending (see the window above). GitHub refuses an approval by the pull request's own author. It is typed
// only: a raw review request would skip the head check.
var PullApprove = kit.Op[PullApproveIn, Review]{
	ID: "github.pull.approve", Version: 1, Title: "Approve a pull request",
	Summary: "Approve pull request {owner}/{name}#{number} at {commit_id}",
	Targets: writeTargets(repoTargets), RuleFields: func(in PullApproveIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(ctx kit.Ctx, in PullApproveIn) (kit.Preview, error) {
		p, err := previewPull(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		return reviewPreview(in.IssueRef, EventApprove, in.CommitID, in.Body, p), nil
	},
	Run: func(ctx kit.Ctx, in PullApproveIn) (Review, error) {
		return submitReview(ctx, in.IssueRef, EventApprove, in.CommitID, in.Body)
	},
}
