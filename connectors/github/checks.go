package github

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// CI state of a pull request's head commit: GitHub's two systems, commit statuses (GET …/commits/{ref}/status,
// the combined status) and check runs (GET …/commits/{ref}/check-runs, GitHub Actions and other apps). An app shows
// one state, so the connector folds both:
//
//	failure  a status is failure or error, or a completed check run concluded other than success, neutral or skipped
//	         (failure, cancelled, timed_out, action_required, startup_failure, stale, …)
//	pending  otherwise, a status is pending or a check run is not completed
//	success  otherwise, at least one status or check run, all passed
//	none     no statuses and no check runs (GitHub's combined status says "pending" then; the connector doesn't)
//
// This is stricter than GitHub's merge box, which doesn't block on stale or action_required runs: kelso shows
// them as failing, since someone has to act.
//
// Each list is read as one page of up to 100 entries (statuses are the latest per context, check runs the latest
// per name, as GitHub filters by default); more than that is reported as complete: false, and the state is folded
// from what was read.

// CI states.
const (
	CISuccess = "success"
	CIFailure = "failure"
	CIPending = "pending"
	CINone    = "none"
)

// CIState is the folded CI state of a commit with its counts.
type CIState struct {
	// State is success, failure, pending or none (see the package's CI notes).
	State     string `json:"state"`
	Statuses  int    `json:"statuses"`
	CheckRuns int    `json:"check_runs"`
	Failing   int    `json:"failing"`
	Pending   int    `json:"pending"`
	// Complete is false when GitHub has more statuses or check runs than one page shows.
	Complete bool `json:"complete"`
}

type ghStatus struct {
	State       string  `json:"state"`
	Context     string  `json:"context"`
	Description *string `json:"description"`
	TargetURL   *string `json:"target_url"`
	Creator     *ghUser `json:"creator"`
	UpdatedAt   string  `json:"updated_at"`
}

type ghCombinedStatus struct {
	State      string     `json:"state"`
	TotalCount int        `json:"total_count"`
	Statuses   []ghStatus `json:"statuses"`
}

type ghCheckRun struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Status      string  `json:"status"`
	Conclusion  *string `json:"conclusion"`
	StartedAt   *string `json:"started_at"`
	CompletedAt *string `json:"completed_at"`
	HTMLURL     string  `json:"html_url"`
	App         *struct {
		Slug string `json:"slug"`
	} `json:"app"`
	Output struct {
		Title *string `json:"title"`
	} `json:"output"`
}

type ghCheckRuns struct {
	TotalCount int          `json:"total_count"`
	CheckRuns  []ghCheckRun `json:"check_runs"`
}

// Status is one commit status: a context's latest state, set by an integration (a CI service, a bot).
type Status struct {
	Context string `json:"context"`
	// State is error, failure, pending or success.
	State       string `json:"state"`
	Description string `json:"description,omitempty"`
	// Creator is the login that set the status.
	Creator   string `json:"creator,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=standard"`
	// URL is the page the integration links to: its own choice, not GitHub's.
	URL string `json:"url,omitempty" kelso:"view=full"`
}

// CheckRun is one check run: a check of an app (GitHub Actions, another CI app) on the commit.
type CheckRun struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Status is queued, in_progress, completed, waiting, requested or pending.
	Status string `json:"status"`
	// Conclusion is set once completed: success, failure, neutral, cancelled, skipped, timed_out, action_required,
	// startup_failure or stale.
	Conclusion string `json:"conclusion,omitempty"`
	// App is the slug of the app that runs the check: the field map names it as the author of the run's name and
	// title. GitHub limits slugs to [a-z0-9-], so it is not free text itself.
	App         string `json:"app,omitempty"`
	Title       string `json:"title,omitempty" kelso:"view=standard"`
	StartedAt   string `json:"started_at,omitempty" kelso:"view=full"`
	CompletedAt string `json:"completed_at,omitempty" kelso:"view=full"`
	URL         string `json:"url,omitempty" kelso:"view=full"`
}

// Checks is a pull request head's CI state with its statuses and check runs.
type Checks struct {
	Repo    string `json:"repo"` // "owner/name" in lower case
	Number  int    `json:"number"`
	HeadSHA string `json:"head_sha"`
	// CI is the folded state of the statuses and check runs below.
	CI        CIState    `json:"ci"`
	Statuses  []Status   `json:"statuses"`
	CheckRuns []CheckRun `json:"check_runs"`
}

// checkRunPassed: a completed check run that doesn't hold a merge back.
func checkRunPassed(conclusion string) bool {
	return conclusion == "success" || conclusion == "neutral" || conclusion == "skipped"
}

// fold computes the CI state of statuses and check runs.
func fold(st []Status, runs []CheckRun, complete bool) CIState {
	s := CIState{Statuses: len(st), CheckRuns: len(runs), Complete: complete}
	for _, x := range st {
		switch x.State {
		case "success":
		case "pending":
			s.Pending++
		default: // failure, error, and anything GitHub adds later
			s.Failing++
		}
	}
	for _, r := range runs {
		switch {
		case r.Status != "completed":
			s.Pending++
		case !checkRunPassed(r.Conclusion):
			s.Failing++
		}
	}
	switch {
	case s.Failing > 0:
		s.State = CIFailure
	case s.Pending > 0:
		s.State = CIPending
	case s.Statuses+s.CheckRuns > 0:
		s.State = CISuccess
	default:
		s.State = CINone
	}
	return s
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// validSHA: a full commit sha (SHA-1 or SHA-256), lower-case hex.
func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// errBadHead: GitHub stated a head that isn't a full sha; the connector never puts such a value in a path.
var errBadHead = &kit.CallError{Code: problem.UpstreamError, Reason: "GitHub stated no valid head commit for the pull request"}

// readChecks reads a commit's statuses and check runs (one page each).
func readChecks(ctx kit.Ctx, repo RepoRef, sha string) (Checks, error) {
	if !validSHA(sha) {
		return Checks{}, errBadHead
	}
	out := Checks{Repo: repo.full(), HeadSHA: sha, Statuses: []Status{}, CheckRuns: []CheckRun{}}
	var cs ghCombinedStatus
	err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/commits/{ref}/status", repo.path(sha), kit.Query("per_page", "100")), &cs)
	if err != nil {
		return Checks{}, err
	}
	for _, s := range cs.Statuses {
		st := Status{Context: s.Context, State: s.State, Description: deref(s.Description), UpdatedAt: s.UpdatedAt, URL: deref(s.TargetURL)}
		if s.Creator != nil {
			st.Creator = s.Creator.Login
		}
		out.Statuses = append(out.Statuses, st)
	}
	var cr ghCheckRuns
	err = do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/commits/{ref}/check-runs", repo.path(sha), kit.Query("per_page", "100")), &cr)
	if err != nil {
		return Checks{}, err
	}
	for _, r := range cr.CheckRuns {
		run := CheckRun{ID: r.ID, Name: r.Name, Status: r.Status, Conclusion: deref(r.Conclusion), Title: deref(r.Output.Title),
			StartedAt: deref(r.StartedAt), CompletedAt: deref(r.CompletedAt), URL: r.HTMLURL}
		if r.App != nil {
			run.App = r.App.Slug
		}
		out.CheckRuns = append(out.CheckRuns, run)
	}
	complete := cs.TotalCount <= len(cs.Statuses) && cr.TotalCount <= len(cr.CheckRuns)
	out.CI = fold(out.Statuses, out.CheckRuns, complete)
	return out, nil
}

// PullChecksIn reads a pull request's CI state.
type PullChecksIn struct {
	IssueRef
	kit.View
}

// PullChecksGet reads the pull request, then the combined status and the check runs of its head commit, and folds
// them into one CI state. Three requests: the pull request (for its head sha), the statuses and the check runs.
// Statuses and check runs are set by integrations and apps, so their names, descriptions, titles and links are
// free text.
var PullChecksGet = kit.Op[PullChecksIn, Checks]{
	ID: "github.pull.checks.get", Version: 1, Title: "Get the CI state of a pull request",
	Summary: "Read the CI state of {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in PullChecksIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in PullChecksIn) (Checks, error) {
		p, err := getPull(ctx, in.IssueRef)
		if err != nil {
			return Checks{}, err
		}
		out, err := readChecks(ctx, in.RepoRef, p.Head.SHA)
		if err != nil {
			return Checks{}, err
		}
		out.Number = in.Number
		return out, nil
	},
}
