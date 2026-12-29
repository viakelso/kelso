package gitlab

import (
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// User-scoped lists: gitlab.issue.list and gitlab.mr.list take the project as optional
// and an involvement of the account. Without a project they list across every project the account can see, through
// GitLab's /issues and /merge_requests; the involvement chooses GitLab's scope (or, for reviews, reviewer_id), so the
// account's own role decides what is listed and no other user can be named.

// Involvements of the account in an issue or a merge request.
const (
	InvolvementAssignee = "assignee" // scope=assigned_to_me
	InvolvementAuthor   = "author"   // scope=created_by_me
	InvolvementReviewer = "reviewer" // scope=all&reviewer_id=<account> (merge requests only)
)

// ListScope is the optional project of a list.
type ListScope struct {
	Project int64 `json:"project,omitempty" kelso:"summary,target" doc:"Numeric project id, as the project's overview page shows it (not its path). Without it, involvement lists across every project the account can see." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// Fixed refusals of a list's scope.
var (
	errNoScope        = invalid("name a project, an involvement, or both")
	errOtherAccount   = invalid("account names another user: an involvement is the connection's own account's")
	errAccountUnknown = &kit.CallError{Code: problem.TargetUnresolved, Reason: "the connection's account isn't known yet, so its reviews can't be listed"}
)

// accountID returns the connection's account as GitLab's numeric user id (0 when unknown).
func accountID(ctx kit.Ctx) int64 {
	n, ok := parseID(ctx.Connection().Account)
	if !ok {
		return 0
	}
	return n
}

// reviewer returns the reviewer id involvement reviewer sends: the connection's account; a given account must be it.
func reviewer(ctx kit.Ctx, given int64) (int64, error) {
	acct := accountID(ctx)
	switch {
	case acct == 0:
		return 0, errAccountUnknown
	case given != 0 && given != acct:
		return 0, errOtherAccount
	}
	return acct, nil
}

// listScope returns a list's path (the project's list, or the user-scoped one) and the query its involvement adds.
func (s ListScope) listScope(ctx kit.Ctx, k itemKind, involvement string, account int64) (string, []kit.RequestOption, error) {
	if account != 0 && involvement != InvolvementReviewer {
		return "", nil, invalid("account is only for involvement reviewer")
	}
	path := "/" + k.seg
	var opts []kit.RequestOption
	if s.Project != 0 {
		path = "/projects/{project}/" + k.seg
		opts = append(opts, kit.Path(s.Project))
	} else if involvement == "" {
		return "", nil, errNoScope
	}
	switch involvement {
	case InvolvementAssignee:
		opts = append(opts, kit.Query("scope", "assigned_to_me"))
	case InvolvementAuthor:
		opts = append(opts, kit.Query("scope", "created_by_me"))
	case InvolvementReviewer:
		if k != mrKind {
			return "", nil, invalid("involvement reviewer is for merge requests")
		}
		id, err := reviewer(ctx, account)
		if err != nil {
			return "", nil, err
		}
		opts = append(opts, kit.Query("scope", "all"), kit.Query("reviewer_id", strconv.FormatInt(id, 10)))
	}
	return path, opts, nil
}
