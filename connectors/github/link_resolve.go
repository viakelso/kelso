package github

import (
	"strconv"
	"strings"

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

// LinkIn is a link somebody pasted. The pattern holds the host, so another one is refused before the rules are asked.
type LinkIn struct {
	Link string `json:"link" kelso:"free_text" doc:"An https://github.com/… link to a repository, or to an issue, pull request, comment or review in one. It is not opened." jsonschema:"maxLength=2048,pattern=^https://(www\\.)?github\\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+([/?#].*)?$"`
}

// Link is the place a link names, read from GitHub, and the item in it, taken from the link and not read.
type Link struct {
	ID         int64  `json:"id"`        // the repository's
	FullName   string `json:"full_name"` // "owner/name" in lower case
	Owner      string `json:"owner"`
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	// Kind is what the link points to: repo, issue, pull, comment (on either), review, review_comment (on code), or
	// other, a page of the repository that is none of these.
	Kind string `json:"kind"`
	// Number is the issue's or pull request's, also for what was written on it.
	Number int `json:"number,omitempty"`
	// ItemID is the id of the comment, review or review comment.
	ItemID int64 `json:"item_id,omitempty"`
}

// linkTarget is what the text of a link says.
type linkTarget struct {
	RepoRef
	kind   string
	number int
	itemID int64
}

// parseLink reads a link that LinkIn's pattern let through. A name that isn't a repository's is refused as a target.
func parseLink(link string) linkTarget {
	_, rest, _ := strings.Cut(link, "github.com/")
	rest, fragment, _ := strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	seg := strings.Split(strings.TrimRight(rest, "/"), "/")
	for len(seg) < 4 {
		seg = append(seg, "")
	}
	t := linkTarget{RepoRef: RepoRef{Owner: strings.ToLower(seg[0]), Name: strings.TrimSuffix(strings.ToLower(seg[1]), ".git")}}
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
	ID: "github.link.resolve", Version: 1, Title: "Find what a link points to", Summary: "Find what a GitHub link points to",
	Targets: repoTargets, RuleFields: func(in LinkIn) map[string][]string {
		t := parseLink(in.Link)
		return map[string][]string{"owner": {t.Owner}, "name": {t.Name}, "repo": {t.full()}}
	},
	Run: func(ctx kit.Ctx, in LinkIn) (Link, error) {
		t := parseLink(in.Link)
		var raw ghRepo
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}", t.path()), &raw); err != nil {
			return Link{}, err
		}
		r := projectRepo(raw)
		return Link{ID: r.ID, FullName: r.FullName, Owner: r.Owner, Name: r.Name, Visibility: r.Visibility,
			Kind: t.kind, Number: t.number, ItemID: t.itemID}, nil
	},
}
