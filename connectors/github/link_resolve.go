package github

import (
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// A pasted link (1.22.0; 39 Finding a place): github.link.resolve takes the repository and the item from the text of a
// github.com address. The address is never requested, whatever it holds: only the repository it names is read, over the API.

// What a link points to, as the link says it: GitHub opens /issues/7 and /pull/7 for either.
const (
	linkRepo          = "repo"
	linkIssue         = "issue"
	linkPull          = "pull"
	linkComment       = "comment"
	linkReview        = "review"
	linkReviewComment = "review_comment"
	linkOther         = "other"
)

// LinkIn is a link somebody pasted. The pattern holds the host, so another one is refused before the rules are asked. What often
// comes with a pasted link, white space and <…>, is left off (parseLink).
type LinkIn struct {
	Link string `json:"link" kelso:"free_text" doc:"A link (URL) to a repository on github.com, or to an issue, pull request, comment or review in one, as the browser shows it. It must begin with https:// and the repository's owner and name: https://github.com/owner/name/… . It is not opened." jsonschema:"maxLength=2048,pattern=^\\s*<?https://(www\\.)?github\\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+([/?#].*)?>?\\s*$"`
}

// Link is the place a link names, read from GitHub, and the item in it, taken from the link and not read.
type Link struct {
	ID         int64  `json:"id"`        // the repository's
	FullName   string `json:"full_name"` // "owner/name"; like Owner and Name in lower case
	Owner      string `json:"owner"`
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	Kind       string `json:"kind" doc:"What the link points to, as its text says: repo, issue, pull, comment (on an issue or a pull request), review, review_comment (on code), or other: something else in the repository that isn't told here, such as a file, a commit or a discussion. An issue may be a pull request, because GitHub opens either by the same link. Only the repository was read, so the item may not exist." jsonschema:"enum=repo|issue|pull|comment|review|review_comment|other"`
	Number     int    `json:"number,omitempty" doc:"The issue's or pull request's number, also for a comment or review on it. Read it with github.issue.get or github.pull.get."`
	ItemID     int64  `json:"item_id,omitempty" doc:"The id of the comment, review or review comment. No operation takes it: find it in github.issue.comment.list (comment) or github.pull.review.list (review) of number; review comments are in github.repo.activity.list."`
}

// linkTarget is what the text of a link says.
type linkTarget struct {
	RepoRef
	kind   string
	number int
	itemID int64
	unfit  string // why the link is refused, "" if it isn't
}

// notOwners are the first words of GitHub's own pages, where a repository's address has its owner.
var notOwners = []string{"orgs", "users", "settings", "topics", "apps", "search", "notifications", "marketplace", "sponsors", "login"}

// Why a link is refused, in words for whoever pasted it.
const (
	linkNoRepo  = "the link names no repository, but another page of GitHub"
	linkBadPath = "the link's path has empty parts, dots or characters that a browser changes before it opens the link; give the address that the browser shows"
)

// browserMoves reports whether a browser asks for another path than the one written: it resolves dots and takes a backslash for
// a slash and leaves tabs and line breaks out. An empty part is none of GitHub's own addresses.
func browserMoves(seg string) bool {
	dots := strings.ReplaceAll(strings.ToLower(seg), "%2e", ".")
	return dots == "" || dots == "." || dots == ".." || strings.ContainsAny(seg, "\\\t\r\n")
}

// parseLink reads a link that LinkIn's pattern let through. A name that isn't a repository's is refused as a target.
func parseLink(link string) linkTarget {
	link = strings.TrimSpace(link)
	if s, ok := strings.CutPrefix(link, "<"); ok {
		link = strings.TrimSuffix(s, ">")
	}
	_, rest, _ := strings.Cut(link, "github.com/")
	rest, fragment, _ := strings.Cut(rest, "#")
	fragment, _, _ = strings.Cut(fragment, ":~:") // a marked text, which Chrome adds
	rest, _, _ = strings.Cut(rest, "?")
	seg := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	moved := slices.ContainsFunc(seg, browserMoves)
	for len(seg) < 4 {
		seg = append(seg, "")
	}
	t := linkTarget{RepoRef: RepoRef{Owner: strings.ToLower(seg[0]), Name: strings.TrimSuffix(strings.ToLower(seg[1]), ".git")}}
	switch {
	case slices.Contains(notOwners, t.Owner):
		t.unfit = linkNoRepo
	case moved:
		t.unfit = linkBadPath
	}
	if t.unfit != "" {
		return t
	}
	n, err := strconv.ParseUint(seg[3], 10, 31)
	if err != nil {
		n = 0 // a number out of range comes with the largest in it
	}
	switch {
	case seg[2] == "":
		t.kind = linkRepo
		return t
	case n > 0 && seg[2] == "issues":
		t.kind = linkIssue
	case n > 0 && seg[2] == "pull":
		t.kind = linkPull
	default:
		t.kind = linkOther
		return t
	}
	t.number = int(n)
	for _, a := range []struct{ prefix, kind string }{
		{"issuecomment-", linkComment}, {"pullrequestreview-", linkReview}, {"discussion_r", linkReviewComment}, {"r", linkReviewComment},
	} {
		if a.kind != linkComment && t.kind != linkPull {
			continue
		}
		if s, ok := strings.CutPrefix(fragment, a.prefix); ok {
			if id, err := strconv.ParseInt(s, 10, 64); err == nil && id > 0 {
				t.kind, t.itemID = a.kind, id
				break
			}
		}
	}
	return t
}

// LinkResolve says which repository a link names and what in it. The rules see the repository as they do for
// github.repo.get, which the manifest declares as covered.
var LinkResolve = kit.Op[LinkIn, Link]{
	ID: "github.link.resolve", Version: 1, Title: "Find what a link (URL) points to",
	Summary: "Find what a link into {repo} points to",
	Targets: repoTargets, RuleFields: func(in LinkIn) map[string][]string {
		t := parseLink(in.Link)
		return map[string][]string{"owner": {t.Owner}, "name": {t.Name}, "repo": {t.full()}}
	},
	Run: func(ctx kit.Ctx, in LinkIn) (Link, error) {
		t := parseLink(in.Link)
		if t.unfit != "" {
			return Link{}, &kit.CallError{Code: problem.InvalidInput, Reason: t.unfit}
		}
		var raw ghRepo
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}", t.path()), &raw); err != nil {
			return Link{}, err
		}
		r := projectRepo(raw)
		return Link{ID: r.ID, FullName: r.FullName, Owner: r.Owner, Name: r.Name, Visibility: r.Visibility,
			Kind: t.kind, Number: t.number, ItemID: t.itemID}, nil
	},
}
