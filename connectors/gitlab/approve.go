package gitlab

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Approvals and the merge: gitlab.mr.approvals.get, gitlab.mr.approve,
// gitlab.mr.unapprove and gitlab.mr.merge. Approve and merge pin the head commit the approver reviewed (sha), which
// GitLab checks itself: a head that moved is refused (409), so an approval or a merge never lands on code nobody
// saw. Their previews read the merge request through gitlab.mr.get and gitlab.mr.approvals.get as declared op reads
// (kit.ReadOp, screened as those ops' outputs); their runs read it as declared reads (kit.ReadRaw), so a repeat
// that has nothing to change sends nothing.

// --- gitlab.mr.approvals.get ---

type glApprovals struct {
	ID                int64 `json:"id"`
	IID               int64 `json:"iid"`
	ProjectID         int64 `json:"project_id"`
	Approved          bool  `json:"approved"`
	ApprovalsRequired int   `json:"approvals_required"`
	ApprovalsLeft     int   `json:"approvals_left"`
	ApprovedBy        []struct {
		User glUser `json:"user"`
	} `json:"approved_by"`
	UserHasApproved bool `json:"user_has_approved"`
	UserCanApprove  bool `json:"user_can_approve"`
}

// Approvals is a merge request's approval state, as the connection's account sees it.
type Approvals struct {
	// ID is the merge request's global id (its identity, as gitlab.mr.get's id).
	ID        int64 `json:"id"`
	ProjectID int64 `json:"project_id"`
	IID       int64 `json:"iid"`
	// Approved is whether the merge request has the approvals its rules require.
	Approved          bool      `json:"approved"`
	ApprovalsRequired int       `json:"approvals_required"`
	ApprovalsLeft     int       `json:"approvals_left"`
	ApprovedBy        []UserRef `json:"approved_by"`
	// UserHasApproved and UserCanApprove are the connection's account's.
	UserHasApproved bool `json:"user_has_approved"`
	UserCanApprove  bool `json:"user_can_approve"`
}

func projectApprovals(a glApprovals, ref ItemRef) Approvals {
	out := Approvals{ID: a.ID, ProjectID: ref.Project, IID: ref.IID, Approved: a.Approved, ApprovalsRequired: a.ApprovalsRequired,
		ApprovalsLeft: a.ApprovalsLeft, ApprovedBy: []UserRef{}, UserHasApproved: a.UserHasApproved, UserCanApprove: a.UserCanApprove}
	for _, b := range a.ApprovedBy {
		out.ApprovedBy = append(out.ApprovedBy, UserRef{ID: b.User.ID, Username: b.User.Username})
	}
	return out
}

// ApprovalsIn reads a merge request's approval state.
type ApprovalsIn struct {
	ItemRef
}

const approvalsRoute = "/projects/{project}/merge_requests/{iid}/approvals"

// MRApprovalsGet reads a merge request's approval state: whether it is approved, by whom, and whether the account
// has approved it or may.
var MRApprovalsGet = kit.Op[ApprovalsIn, Approvals]{
	ID: "gitlab.mr.approvals.get", Version: 1, Title: "Get a merge request's approvals",
	Summary: "Read the approvals of merge request !{iid} of GitLab project {project}", Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ApprovalsIn) (Approvals, error) {
		var a glApprovals
		if err := do(ctx, ctx.Request("GET", approvalsRoute, in.path()), &a); err != nil {
			return Approvals{}, err
		}
		return projectApprovals(a, in.ItemRef), nil
	},
}

// readApprovals reads the approval state as a declared read of gitlab.mr.approvals.get, for op code that decides on it.
func readApprovals(ctx kit.Ctx, ref ItemRef) (Approvals, error) {
	resp, err := kit.ReadRaw(ctx, MRApprovalsGet.ID, ctx.Request("GET", approvalsRoute, ref.path()))
	if err != nil {
		return Approvals{}, err
	}
	var a glApprovals
	if err := decode(ctx, resp, &a); err != nil {
		return Approvals{}, err
	}
	return projectApprovals(a, ref), nil
}

// readMR reads a merge request as a declared read of gitlab.mr.get.
func readMR(ctx kit.Ctx, ref ItemRef) (MergeRequest, error) {
	resp, err := kit.ReadRaw(ctx, MRGet.ID, ctx.Request("GET", "/projects/{project}/merge_requests/{iid}", ref.path()))
	if err != nil {
		return MergeRequest{}, err
	}
	var m glMR
	if err := decode(ctx, resp, &m); err != nil {
		return MergeRequest{}, err
	}
	return projectMR(m), nil
}

// previewMR and previewApprovals read for a preview, as declared op reads (screened as the read ops' outputs).
func previewMR(ctx kit.Ctx, ref ItemRef) (MergeRequest, error) {
	var m MergeRequest
	err := kit.ReadOp(ctx, MRGet.ID, ItemIn{ItemRef: ref, View: kit.View{Fields: kit.FieldsStandard}}, &m)
	return m, err
}

func previewApprovals(ctx kit.Ctx, ref ItemRef) (Approvals, error) {
	var a Approvals
	err := kit.ReadOp(ctx, MRApprovalsGet.ID, ApprovalsIn{ItemRef: ref}, &a)
	return a, err
}

// --- shared: pins, refusals, preview text ---

// PinIn names a merge request and pins its head commit.
type PinIn struct {
	ItemRef
	// SHA pins the head commit the approver reviewed: GitLab refuses the approval or the merge when the head moved.
	SHA string `json:"sha" kelso:"summary,target" doc:"The head commit the approval or merge is for (40 or 64 hex digits, gitlab.mr.get's sha): refused if the head has moved." jsonschema:"pattern=^([0-9a-f]{40}|[0-9a-f]{64})$"`
}

// Refusals (fixed text).
const (
	msgHeadMoved    = "the merge request's head is no longer the pinned sha"
	msgMergedElse   = "the merge request was merged at another head"
	msgNotOpen      = "the merge request is not open"
	msgDraft        = "the merge request is a draft"
	msgConflicts    = "the merge request has conflicts"
	msgCantApprove  = "the account can't approve this merge request (its author can't, or the project's rules don't let it)"
	msgMergeRefused = "GitLab refused the merge: the merge request can't be merged now (pipeline, approvals, discussions or a needed rebase)"
)

// statusOf is the service status of a call's error (0 when it has none).
func statusOf(err error) int {
	var se *kit.Error
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

// conflictErr is a refusal before anything is written (Status 0).
func conflictErr(msg string) *kit.Error { return &kit.Error{Class: kit.ErrConflict, Message: msg} }

// pinError refines a write's error: GitLab's 409 to a sha that isn't the head is the fixed head-moved conflict.
func pinError(err error) error {
	var se *kit.Error
	if errors.As(err, &se) && se.Status == 409 {
		out := *se
		out.Class, out.Message = kit.ErrConflict, msgHeadMoved
		return &out
	}
	return err
}

func short(sha string) string { return sha[:min(len(sha), 12)] }

// maxPreviewTitle bounds untrusted text in a preview line, in characters.
const maxPreviewTitle = 160

// untrusted renders text someone else chose (a title, a branch) for a preview: capped and Go-quoted, so control,
// format and separator characters show as escapes and the text can't pass for the connector's own prose.
func untrusted(s string, maxChars int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if utf8.RuneCountInString(s) > maxChars {
		s = string([]rune(s)[:maxChars]) + "…"
	}
	return strconv.Quote(s)
}

// describeMR is the preview's lines about the merge request: title, branches, author, pipeline and conflicts.
func describeMR(m MergeRequest) []string {
	lines := []string{
		"Title (the author's text): " + untrusted(m.Title, maxPreviewTitle),
		"From " + untrusted(m.SourceBranch, 100) + " into " + untrusted(m.TargetBranch, 100) + ", by " + untrusted(m.Author, 64),
	}
	ci := "no pipeline"
	if m.HeadPipeline != nil {
		ci = "pipeline " + untrusted(m.HeadPipeline.Status, 32) + " at " + short(m.HeadPipeline.SHA)
	}
	state := "merge status " + untrusted(m.MergeStatus, 40)
	if m.HasConflicts != nil && *m.HasConflicts {
		state += ", has conflicts"
	}
	return append(lines, "Head "+short(m.SHA)+": "+ci+"; "+state, "Auto-merge: "+autoMergeText(m.AutoMerge))
}

// autoMergeText states the merge request's auto-merge setting for a preview.
func autoMergeText(on *bool) string {
	switch {
	case on == nil:
		return "unknown (GitLab didn't say)"
	case *on:
		return "on"
	}
	return "off"
}

// Approval risk notes (fixed text).
const (
	noteApproval  = "The approval counts toward the merge request's approval rules and is visible to its participants."
	noteAutoMerge = "Auto-merge is on: if this approval completes the approval rules and the pipeline passes, GitLab merges the merge request at once, without another step. A merge can only be reverted by a new commit."
	noteAutoMaybe = "GitLab didn't say whether auto-merge is on: if it is, this approval can complete the merge."
)

// --- gitlab.mr.approve ---

// ApprovalResult is the approval state after approve or unapprove.
type ApprovalResult struct {
	// Changed is false when nothing was sent (already approved, or not approved by the account).
	Changed         bool `json:"changed"`
	UserHasApproved bool `json:"user_has_approved"`
	Approved        bool `json:"approved"`
	ApprovalsLeft   int  `json:"approvals_left"`
}

func approvalResult(a glApprovals, changed bool) ApprovalResult {
	return ApprovalResult{Changed: changed, UserHasApproved: a.UserHasApproved, Approved: a.Approved, ApprovalsLeft: a.ApprovalsLeft}
}

// MRApprove approves a merge request as the account, at the pinned head (POST …/approve with sha). One the account
// already approved is a no-op (nothing is sent); one it can't approve (its own, or the project's rules) is refused
// before sending; GitLab refuses a moved head (conflict). It is critical (risk 4, irreversible in the manifest, so
// the floor holds it for a human with a passkey): with auto-merge on, the approval that completes the rules merges
// the merge request, so an approval can be a merge. Its preview states the auto-merge setting and the approvals
// left.
var MRApprove = kit.Op[PinIn, ApprovalResult]{
	ID: "gitlab.mr.approve", Version: 1, Title: "Approve a merge request",
	Summary: "Approve merge request !{iid} of GitLab project {project} at {sha}", Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in PinIn) (kit.Preview, error) {
		m, err := previewMR(ctx, in.ItemRef)
		if err != nil {
			return kit.Preview{}, err
		}
		a, err := previewApprovals(ctx, in.ItemRef)
		if err != nil {
			return kit.Preview{}, err
		}
		lines := append([]string{"Approve " + mrKind.name(in.ItemRef) + " at head " + short(in.SHA)}, describeMR(m)...)
		lines = append(lines, "Approvals left: "+strconv.Itoa(a.ApprovalsLeft)+" of "+strconv.Itoa(a.ApprovalsRequired))
		pv := kit.Preview{RiskNotes: []string{noteApproval}}
		switch {
		case m.AutoMerge == nil:
			pv.RiskNotes = append(pv.RiskNotes, noteAutoMaybe)
		case *m.AutoMerge:
			pv.RiskNotes = append(pv.RiskNotes, noteAutoMerge)
		}
		switch {
		case a.UserHasApproved:
			lines[0] = "Already approved by the account: " + mrKind.name(in.ItemRef) + "; nothing will be sent."
		case m.SHA != in.SHA:
			pv.RiskNotes = append(pv.RiskNotes, "Will be refused: "+msgHeadMoved+" (now "+short(m.SHA)+").")
		case !a.UserCanApprove:
			pv.RiskNotes = append(pv.RiskNotes, "Will be refused: "+msgCantApprove+".")
		}
		pv.Text = strings.Join(lines, "\n")
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in PinIn) (ApprovalResult, error) {
		a, err := readApprovals(ctx, in.ItemRef)
		if err != nil {
			return ApprovalResult{}, err
		}
		if a.UserHasApproved {
			return ApprovalResult{UserHasApproved: true, Approved: a.Approved, ApprovalsLeft: a.ApprovalsLeft}, nil
		}
		if !a.UserCanApprove {
			return ApprovalResult{}, conflictErr(msgCantApprove)
		}
		var res glApprovals
		err = do(ctx, ctx.Request("POST", mrKind.route("/approve"), in.path(), kit.JSON(map[string]string{"sha": in.SHA})), &res)
		if statusOf(err) == 401 {
			// GitLab answers 401 to an approval the user may not give, including one given meanwhile (another
			// session, a concurrent call): not a refused credential. Read again: approved now is a no-op, anything
			// else the fixed refusal. A credential that is really refused fails this read too, with its own class.
			again, rerr := readApprovals(ctx, in.ItemRef)
			switch {
			case rerr != nil:
				return ApprovalResult{}, rerr
			case again.UserHasApproved:
				return ApprovalResult{UserHasApproved: true, Approved: again.Approved, ApprovalsLeft: again.ApprovalsLeft}, nil
			}
			return ApprovalResult{}, conflictErr(msgCantApprove)
		}
		if err != nil {
			return ApprovalResult{}, pinError(err)
		}
		return approvalResult(res, true), nil
	},
}

// --- gitlab.mr.unapprove ---

// MRUnapprove withdraws the account's approval of a merge request (POST …/unapprove). One the account hasn't
// approved is a no-op (nothing is sent).
var MRUnapprove = kit.Op[ApprovalsIn, ApprovalResult]{
	ID: "gitlab.mr.unapprove", Version: 1, Title: "Withdraw an approval",
	Summary: "Withdraw the approval of merge request !{iid} of GitLab project {project}", Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in ApprovalsIn) (kit.Preview, error) {
		a, err := previewApprovals(ctx, in.ItemRef)
		if err != nil {
			return kit.Preview{}, err
		}
		text := "Withdraw the account's approval of " + mrKind.name(in.ItemRef)
		if !a.UserHasApproved {
			text = "The account hasn't approved " + mrKind.name(in.ItemRef) + "; nothing will be sent."
		}
		return kit.Preview{Text: text, RiskNotes: []string{"Visible to the merge request's participants; it may block the merge again."}}, nil
	},
	Run: func(ctx kit.Ctx, in ApprovalsIn) (ApprovalResult, error) {
		a, err := readApprovals(ctx, in.ItemRef)
		if err != nil {
			return ApprovalResult{}, err
		}
		if !a.UserHasApproved {
			return ApprovalResult{Approved: a.Approved, ApprovalsLeft: a.ApprovalsLeft}, nil
		}
		var res glApprovals
		err = do(ctx, ctx.Request("POST", mrKind.route("/unapprove"), in.path()), &res)
		if statusOf(err) == 404 {
			// GitLab answers 404 when the user hasn't approved: withdrawn meanwhile. Read again: not approved now is
			// the no-op it would have been; otherwise the 404 stands (the merge request is gone).
			if again, rerr := readApprovals(ctx, in.ItemRef); rerr == nil && !again.UserHasApproved {
				return ApprovalResult{Approved: again.Approved, ApprovalsLeft: again.ApprovalsLeft}, nil
			}
		}
		if err != nil {
			return ApprovalResult{}, err
		}
		return approvalResult(res, true), nil
	},
}

// --- gitlab.mr.merge ---

// MergeIn merges a merge request at a pinned head.
type MergeIn struct {
	PinIn
	Squash bool `json:"squash,omitempty" kelso:"summary" doc:"Squash the commits into one (if the project allows it)."`
}

// Merged reports a merge.
type Merged struct {
	Merged bool `json:"merged"`
	// Changed is false when the merge request was already merged at the pinned head (nothing was sent).
	Changed bool `json:"changed"`
	// MergeCommitSHA is the merge (or squash) commit, when GitLab states it.
	MergeCommitSHA string `json:"merge_commit_sha,omitempty"`
}

// mergeCheck decides from the merge request's current state whether to merge, do nothing (already merged at the
// pinned head) or refuse before sending.
func mergeCheck(m MergeRequest, sha string) (noop bool, refuse *kit.Error) {
	switch {
	case m.State == "merged" && m.SHA == sha:
		return true, nil
	case m.State == "merged":
		return false, conflictErr(msgMergedElse)
	case m.State != "opened":
		return false, conflictErr(msgNotOpen)
	case m.SHA != sha:
		return false, conflictErr(msgHeadMoved)
	case m.Draft:
		return false, conflictErr(msgDraft)
	case m.HasConflicts != nil && *m.HasConflicts:
		return false, conflictErr(msgConflicts)
	}
	return false, nil
}

// mergeError refines the merge's error: 409 is a moved head; 405, 406 and 422 are GitLab's refusals of a merge
// request that can't be merged now (pipeline, approvals, discussions, rebase), a conflict with fixed text.
func mergeError(err error) error {
	err = pinError(err)
	var se *kit.Error
	if errors.As(err, &se) && (se.Status == 405 || se.Status == 406 || se.Status == 422) {
		out := *se
		out.Class, out.Message = kit.ErrConflict, msgMergeRefused
		return &out
	}
	return err
}

// MRMerge merges a merge request at the head the approver reviewed (PUT …/merge with sha). Its preview reads the
// merge request as gitlab.mr.get (previewMR); its run reads it first as a declared read, so one already merged at
// the pinned head is a no-op, and a moved head, a closed, draft or conflicting merge request is refused before
// the merge is sent. GitLab checks the sha itself (409), so a head that moves in between is refused too, and refuses
// a merge its rules block (405, 422: pipeline, approvals, discussions, rebase). It is typed only: a raw merge would
// skip these checks. The source branch is kept.
var MRMerge = kit.Op[MergeIn, Merged]{
	ID: "gitlab.mr.merge", Version: 1, Title: "Merge a merge request",
	Summary: "Merge merge request !{iid} of GitLab project {project} at {sha} (squash {squash})", Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in MergeIn) (kit.Preview, error) {
		m, err := previewMR(ctx, in.ItemRef)
		if err != nil {
			return kit.Preview{}, err
		}
		how := "merge"
		if in.Squash {
			how = "squash and merge"
		}
		lines := append([]string{"Merge " + mrKind.name(in.ItemRef) + " (" + how + ") at head " + short(in.SHA)}, describeMR(m)...)
		pv := kit.Preview{RiskNotes: []string{"Irreversible: a merge can only be reverted by a new commit."}}
		switch noop, refuse := mergeCheck(m, in.SHA); {
		case noop:
			lines[0] = "Already merged: " + mrKind.name(in.ItemRef) + " at head " + short(in.SHA) + "; nothing will be sent."
		case refuse != nil:
			pv.RiskNotes = append(pv.RiskNotes, "Will be refused: "+refuse.Message+" (now: head "+short(m.SHA)+", state "+untrusted(m.State, 20)+").")
		}
		pv.Text = strings.Join(lines, "\n")
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in MergeIn) (Merged, error) {
		m, err := readMR(ctx, in.ItemRef)
		if err != nil {
			return Merged{}, err
		}
		noop, refuse := mergeCheck(m, in.SHA)
		if refuse != nil {
			return Merged{}, refuse
		}
		if noop {
			return Merged{Merged: true, MergeCommitSHA: m.MergeCommitSHA}, nil
		}
		body := map[string]any{"sha": in.SHA, "squash": in.Squash}
		var res glMR
		if err := do(ctx, ctx.Request("PUT", mrKind.route("/merge"), in.path(), kit.JSON(body)), &res); err != nil {
			return Merged{}, mergeError(err)
		}
		if res.State != "merged" {
			// GitLab answered 2xx without the merged state: the merge may or may not have happened.
			return Merged{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "GitLab did not confirm the merge"}
		}
		return Merged{Merged: true, Changed: true, MergeCommitSHA: deref(res.MergeCommitSHA)}, nil
	},
}
