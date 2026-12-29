package github

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Links between items (1.11.0; 09 Links between items): the issues a pull request closes when it merges, so a client
// can tell that a pull request and an issue are about the same work. GitHub keeps them as the pull request's
// closingIssuesReferences, from closing keywords in its body ("Fixes #12") and from issues linked to it by hand; only
// GraphQL answers them (REST has no such field).
//
//	POST /graphql   KelsoPullClosingIssues: repository(owner:, name:) { pullRequest(number:) { closingIssuesReferences } }
//
// The route pins the one document (documents: its hash), so the broker sends that query and nothing else there,
// and a read grant can't carry a mutation. Op code sends only the fixed document below, the input in its variables
// (TestDocuments, TestManifestDocuments). Pages of up to 100, GitHub's largest first ("first ... 1 to 100", GraphQL
// node limit).

// maxGraphQLPage is GitHub's largest GraphQL page: "you must supply a first or last argument on any connection ...
// Values of first and last must be within 1-100" (docs.github.com, GraphQL rate and node limits).
const maxGraphQLPage = 100

// gqlDoc is one fixed GraphQL document.
type gqlDoc struct {
	name string // the operation name, sent as operationName
	text string
}

// docClosingIssues reads a page of a pull request's closing issue references.
var docClosingIssues = gqlDoc{name: "KelsoPullClosingIssues", text: `query KelsoPullClosingIssues($owner: String!, $name: String!, $number: Int!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      closingIssuesReferences(first: $first, after: $after) {
        nodes { databaseId number title state url author { login } authorAssociation repository { nameWithOwner } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}`}

// Documents returns the GraphQL documents op code sends, by op (TestDocuments, TestManifestDocuments).
func Documents() map[string][]string {
	return map[string][]string{PullClosingIssueList.ID: {docClosingIssues.text}}
}

// msgGraphQL is the message of a GraphQL error answer GitHub gives no known type for: its messages can quote input,
// so none is passed on.
const msgGraphQL = "GitHub refused the GraphQL query"

// gql sends one document with its variables and decodes the answer's data into out. A non-2xx status is classified
// as any REST answer; a 2xx answer with GraphQL errors is classified by the first error's type (NOT_FOUND,
// FORBIDDEN and INSUFFICIENT_SCOPES, RATE_LIMITED; anything else invalid_input), all with fixed text, unless every
// error's path is under partial and the answer has data: GitHub then answered the rest, with null where it may not
// show a node (a token that can't see another repository's issue), and the data is decoded as it is. A 2xx answer
// without data is kit.ErrUpstreamBody.
func gql(ctx kit.Ctx, d gqlDoc, vars map[string]any, partial []string, out any) error {
	resp, err := doRaw(ctx, request(ctx, "POST", "/graphql",
		kit.JSON(map[string]any{"query": d.text, "operationName": d.name, "variables": vars})))
	if err != nil {
		return err
	}
	var env struct {
		Data   json.RawMessage   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil {
		return kit.ErrUpstreamBody
	}
	partialAnswer := len(partial) > 0 && underPath(env.Errors, partial) && hasData(env.Data)
	if len(env.Errors) > 0 && !partialAnswer {
		var e struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(env.Errors[0], &e)
		switch e.Type {
		case "NOT_FOUND":
			return &kit.Error{Class: kit.ErrNotFound, Status: resp.Status, Message: "the repository or pull request does not exist or the account can't read it"}
		case "FORBIDDEN", "INSUFFICIENT_SCOPES":
			return &kit.Error{Class: kit.ErrSourceForbidden, Status: resp.Status, Message: "GitHub refused the account access"}
		case "RATE_LIMITED":
			at := time.Now()
			if c, ok := ctx.(kit.Clock); ok {
				at = c.Now()
			}
			return &kit.Error{Class: kit.ErrRateLimited, Status: resp.Status, Message: "GitHub's GraphQL rate limit",
				RetryAfter: kit.RetryAfter(resp.Header, at)}
		}
		return &kit.Error{Class: kit.ErrInvalidInput, Status: resp.Status, Message: msgGraphQL}
	}
	if !hasData(env.Data) {
		return kit.ErrUpstreamBody
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return kit.ErrUpstreamBody
	}
	return nil
}

func hasData(d json.RawMessage) bool {
	d = bytes.TrimSpace(d)
	return len(d) > 0 && string(d) != "null"
}

// underPath reports whether every error names a path that starts with prefix (its other elements: field names and
// list indexes).
func underPath(errs []json.RawMessage, prefix []string) bool {
	for _, raw := range errs {
		var e struct {
			Path []any `json:"path"`
		}
		if json.Unmarshal(raw, &e) != nil || len(e.Path) <= len(prefix) {
			return false
		}
		for i, p := range prefix {
			if s, ok := e.Path[i].(string); !ok || s != p {
				return false
			}
		}
	}
	return true
}

// --- service shapes ---

type gqlClosingIssue struct {
	DatabaseID int64  `json:"databaseId"`
	Number     int    `json:"number"`
	Title      string `json:"title"`
	State      string `json:"state"` // OPEN or CLOSED
	URL        string `json:"url"`
	Author     *struct {
		Login string `json:"login"`
	} `json:"author"`
	AuthorAssociation string `json:"authorAssociation"`
	Repository        struct {
		NameWithOwner string `json:"nameWithOwner"`
	} `json:"repository"`
}

type gqlClosingAnswer struct {
	Repository *struct {
		PullRequest *struct {
			ClosingIssuesReferences struct {
				Nodes    []gqlClosingIssue `json:"nodes"`
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
			} `json:"closingIssuesReferences"`
		} `json:"pullRequest"`
	} `json:"repository"`
}

// --- projections ---

// ClosingIssue is an issue a pull request closes when it merges. Title, state, author and url are set only for an
// issue of the pull request's own repository; an issue of another repository carries its ids alone (id, repo,
// number), which the caller reads with github.issue.get on that repository, under its rules.
type ClosingIssue struct {
	ID     int64  `json:"id"`
	Repo   string `json:"repo"` // "owner/name" in lower case
	Number int    `json:"number"`
	Title  string `json:"title,omitempty"`
	State  string `json:"state,omitempty"` // open or closed, as REST spells it
	Author string `json:"author,omitempty"`
	// AuthorAssociation is the author's relation to the repository (OWNER, MEMBER, COLLABORATOR, …).
	AuthorAssociation string `json:"author_association,omitempty"`
	URL               string `json:"url,omitempty"`
}

// ClosingIssuePage is a page of the issues one pull request closes. Repo and Number name the pull request (Repo
// scopes the page for data rules).
type ClosingIssuePage struct {
	Repo   string         `json:"repo"`
	Number int            `json:"number"`
	Items  []ClosingIssue `json:"items"`
	Next   string         `json:"next,omitempty"`
	kit.PageState
}

// --- github.pull.closing_issue.list ---

// PullClosingIssueListIn lists the issues a pull request closes.
type PullClosingIssueListIn struct {
	kit.PageInput
	IssueRef
}

// PullClosingIssueList lists the issues a pull request closes when it merges, in GitHub's order. A number that is an
// issue's, not a pull request's, is not_found. An issue whose repository GitHub doesn't name is left out (withheld).
var PullClosingIssueList = kit.Op[PullClosingIssueListIn, ClosingIssuePage]{
	ID: "github.pull.closing_issue.list", Version: 1, Title: "List the issues a pull request closes",
	Summary: "List issues closed by pull request {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in PullClosingIssueListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in PullClosingIssueListIn) (ClosingIssuePage, error) {
		vars := map[string]any{"owner": in.Owner, "name": in.Name, "number": in.Number,
			"first": kit.Limit(in.Limit, 20, maxGraphQLPage)}
		if in.Cursor != "" {
			vars["after"] = in.Cursor
		}
		var raw gqlClosingAnswer
		// A reference the token may not show is a null node with an error under the nodes: withheld below.
		partial := []string{"repository", "pullRequest", "closingIssuesReferences", "nodes"}
		if err := gql(ctx, docClosingIssues, vars, partial, &raw); err != nil {
			return ClosingIssuePage{}, err
		}
		if raw.Repository == nil || raw.Repository.PullRequest == nil {
			return ClosingIssuePage{}, &kit.Error{Class: kit.ErrNotFound, Message: "the repository or pull request does not exist or the account can't read it"}
		}
		refs := raw.Repository.PullRequest.ClosingIssuesReferences
		page := ClosingIssuePage{Repo: in.full(), Number: in.Number, Items: make([]ClosingIssue, 0, len(refs.Nodes)), Complete: true}
		for _, n := range refs.Nodes {
			repo := canonicalFullName(n.Repository.NameWithOwner)
			if repo == "" || n.Number <= 0 {
				// names no repository or number (a null node GitHub may not show): nothing the caller could read it by
				page.Withhold()
				continue
			}
			c := ClosingIssue{ID: n.DatabaseID, Repo: repo, Number: n.Number}
			if repo == in.full() {
				c.Title, c.State, c.URL, c.AuthorAssociation = n.Title, strings.ToLower(n.State), n.URL, n.AuthorAssociation
				if n.Author != nil {
					c.Author = n.Author.Login
				}
			}
			page.Items = append(page.Items, c)
		}
		// more references behind a cursor kelso can't carry: service_cap beside any withheld
		page.Next = page.Rest(refs.PageInfo.HasNextPage, refs.PageInfo.EndCursor)
		return page, nil
	},
}
