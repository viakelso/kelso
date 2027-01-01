package github

import (
	"errors"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

type ghRepo struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	FullName      string  `json:"full_name"`
	Owner         ghUser  `json:"owner"`
	Private       bool    `json:"private"`
	Visibility    string  `json:"visibility"`
	Archived      bool    `json:"archived"`
	Fork          bool    `json:"fork"`
	DefaultBranch string  `json:"default_branch"`
	Description   *string `json:"description"`
	HTMLURL       string  `json:"html_url"`
	PushedAt      string  `json:"pushed_at"`
	Permissions   *struct {
		Admin    bool `json:"admin"`
		Maintain bool `json:"maintain"`
		Push     bool `json:"push"`
		Triage   bool `json:"triage"`
		Pull     bool `json:"pull"`
	} `json:"permissions"`
}

// Repo is the projection of a repository.
type Repo struct {
	// ID is GitHub's repository id: kept through renames and transfers (the item identity).
	ID int64 `json:"id"`
	// FullName is "owner/name" in lower case, the canonical form of the repo target.
	FullName string `json:"full_name"`
	// Owner and Name are in lower case too, as every input takes them (RepoRef).
	Owner string `json:"owner"`
	Name  string `json:"name"`
	// Visibility is public, private or internal; derived from private when GitHub doesn't state it.
	Visibility    string `json:"visibility"`
	Archived      bool   `json:"archived,omitempty"`
	Fork          bool   `json:"fork,omitempty"`
	DefaultBranch string `json:"default_branch,omitempty" kelso:"view=standard"`
	// Permission is the caller's highest permission: admin, maintain, push, triage or pull.
	Permission  string `json:"permission,omitempty" kelso:"view=standard"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
	URL         string `json:"url,omitempty" kelso:"view=full"`
	PushedAt    string `json:"pushed_at,omitempty" kelso:"view=full"`
}

func projectRepo(r ghRepo) Repo {
	out := Repo{ID: r.ID, FullName: strings.ToLower(r.FullName), Owner: strings.ToLower(r.Owner.Login), Name: strings.ToLower(r.Name), Visibility: r.Visibility, Archived: r.Archived,
		Fork: r.Fork, DefaultBranch: r.DefaultBranch, URL: r.HTMLURL, PushedAt: r.PushedAt}
	if out.Visibility == "" {
		out.Visibility = "public"
		if r.Private {
			out.Visibility = "private"
		}
	}
	if r.Description != nil {
		out.Description = *r.Description
	}
	if p := r.Permissions; p != nil {
		switch {
		case p.Admin:
			out.Permission = "admin"
		case p.Maintain:
			out.Permission = "maintain"
		case p.Push:
			out.Permission = "push"
		case p.Triage:
			out.Permission = "triage"
		case p.Pull:
			out.Permission = "pull"
		}
	}
	return out
}

// --- github.repo.list ---

// RepoListIn lists the caller's repositories.
type RepoListIn struct {
	kit.PageInput
	kit.View
	Visibility string `json:"visibility,omitempty" kelso:"summary" doc:"all (default), public or private." jsonschema:"enum=all|public|private"`
	Sort       string `json:"sort,omitempty" kelso:"summary" doc:"created, updated, pushed or full_name (default)." jsonschema:"enum=created|updated|pushed|full_name"`
}

// RepoList lists the repositories the account can reach (its own, collaborations and organisations').
var RepoList = kit.Op[RepoListIn, kit.Page[Repo]]{
	ID: "github.repo.list", Version: 1, Title: "List repositories", Summary: "List the GitHub repositories of {connection}",
	Run: func(ctx kit.Ctx, in RepoListIn) (kit.Page[Repo], error) {
		opts := append(pageQuery(in.PageInput, 30), kit.QueryIf("visibility", in.Visibility), kit.QueryIf("sort", in.Sort))
		resp, err := doRaw(ctx, request(ctx, "GET", "/user/repos", opts...))
		if err != nil {
			return kit.Page[Repo]{}, err
		}
		var raw []ghRepo
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[Repo]{}, err
		}
		page := kit.Page[Repo]{Items: make([]Repo, 0, len(raw)), Complete: true}
		for _, r := range raw {
			page.Items = append(page.Items, projectRepo(r))
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// --- github.repo.get ---

// RepoIn names a repository.
type RepoIn struct {
	RepoRef
	kit.View
}

// RepoGet reads one repository.
var RepoGet = kit.Op[RepoIn, Repo]{
	ID: "github.repo.get", Version: 1, Title: "Get a repository", Summary: "Read repository {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in RepoIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in RepoIn) (Repo, error) {
		var r ghRepo
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}", in.path()), &r); err != nil {
			return Repo{}, err
		}
		return projectRepo(r), nil
	},
}

// --- github.repo.delete ---

// RepoDeleteIn names the repository to delete.
type RepoDeleteIn struct {
	RepoRef
}

// Deleted reports a deletion.
type Deleted struct {
	// Deleted is true when this call deleted the repository.
	Deleted bool `json:"deleted"`
	// AlreadyGone is true when GitHub reported no such repository: an earlier attempt of the same call deleted it
	// (its answer was lost and the call was retried, as natural idempotency allows), or this credential no longer
	// sees it. Either way the repository is not there for this connection; nothing was deleted by this call. (A new
	// call for a repository this credential doesn't see is refused before it runs: its repo_id can't be resolved.)
	AlreadyGone bool `json:"already_gone,omitempty"`
}

// RepoDelete deletes a repository: a floor op (destructive, irreversible), typed only. GitHub refuses it unless the
// credential has the delete_repo scope and admin rights; the OAuth app variant doesn't request delete_repo, so
// only a personal access token with that scope can delete. A 404 is reported as already gone, not as a failure,
// so a retry after a lost answer doesn't record a delete that happened as one that failed.
var RepoDelete = kit.Op[RepoDeleteIn, Deleted]{
	ID: "github.repo.delete", Version: 1, Title: "Delete a repository", Summary: "Delete repository {owner}/{name}",
	Targets: writeTargets(repoTargets), RuleFields: func(in RepoDeleteIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in RepoDeleteIn) (kit.Preview, error) {
		return kit.Preview{
			Text:      "Delete the repository " + in.full() + " with its code, issues, pull requests, wiki and releases.",
			RiskNotes: []string{"Irreversible: GitHub can restore a deleted repository only in some cases, for a limited time."},
		}, nil
	},
	Run: func(ctx kit.Ctx, in RepoDeleteIn) (Deleted, error) {
		err := do(ctx, request(ctx, "DELETE", "/repos/{owner}/{name}", in.path()), nil)
		var se *kit.Error
		switch {
		case err == nil:
			return Deleted{Deleted: true}, nil
		case errors.As(err, &se) && se.Class == kit.ErrNotFound && se.Status == 404:
			return Deleted{AlreadyGone: true}, nil
		default:
			return Deleted{}, err
		}
	},
}
