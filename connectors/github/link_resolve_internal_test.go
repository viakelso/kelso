package github

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// linkPattern is the input's pattern, which refuses a link before parseLink sees it.
var linkPattern = regexp.MustCompile(func() string {
	_, p, _ := strings.Cut(reflect.TypeFor[LinkIn]().Field(0).Tag.Get("jsonschema"), "pattern=")
	return p
}())

// What a link says is taken apart as GitHub's own pages write it. An item that can't be read from it is never guessed: the link
// then points to some page of the repository, or to the issue or pull request without the comment.
func TestParseLink(t *testing.T) {
	const base = "https://github.com/Kelso-Test/Widgets"
	for link, want := range map[string]linkTarget{
		base:                                 {kind: linkRepo},
		base + "/":                           {kind: linkRepo},
		base + ".git":                        {kind: linkRepo},
		base + "?tab=readme-ov-file#widgets": {kind: linkRepo},
		"https://www.github.com/kelso-test/widgets/issues/7": {kind: linkIssue, number: 7},
		base + "/issues/7/?notification_referrer_id=x#top":   {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment-501":                  {kind: linkComment, number: 7, itemID: 501},
		base + "/pull/3":                                     {kind: linkPull, number: 3},
		base + "/pull/3/files":                               {kind: linkPull, number: 3},
		base + "/pull/3#issuecomment-501":                    {kind: linkComment, number: 3, itemID: 501},
		base + "/pull/3#pullrequestreview-601":               {kind: linkReview, number: 3, itemID: 601},
		base + "/pull/3#discussion_r701":                     {kind: linkReviewComment, number: 3, itemID: 701},
		base + "/pull/3/files#r701":                          {kind: linkReviewComment, number: 3, itemID: 701},

		"  " + base + "/issues/7\n":                            {kind: linkIssue, number: 7},
		"<" + base + "/issues/7>":                              {kind: linkIssue, number: 7},
		"<" + base + ">":                                       {kind: linkRepo},
		base + "/issues/7#issuecomment-501:~:text=look%20here": {kind: linkComment, number: 7, itemID: 501},
		base + "/issues/7#:~:text=look":                        {kind: linkIssue, number: 7},

		"<" + base + "|the code>":             {kind: linkRepo},
		"<" + base + "/issues/7|Widgets > 7>": {kind: linkIssue, number: 7},
		base + "/issues/7.":                   {kind: linkIssue, number: 7},
		base + "/pull/3#discussion_r701).":    {kind: linkReviewComment, number: 3, itemID: 701},
		base + ").":                           {kind: linkRepo},

		base + "/issues/7#discussion_r701":                   {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment-x":                    {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment-99999999999999999999": {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment--5":                   {kind: linkIssue, number: 7},
		base + "/issues":                                     {kind: linkOther},
		base + "/issues/0":                                   {kind: linkOther},
		base + "/issues/2147483648":                          {kind: linkOther},
		base + "/issues/%37":                                 {kind: linkOther},
		base + "/blob/main/issues/7":                         {kind: linkOther},
		base + "?to=https://github.com/other/place/issues/7": {kind: linkRepo},
		base + "#https://github.com/other/place/pull/7":      {kind: linkRepo},
	} {
		want.RepoRef = RepoRef{Owner: "kelso-test", Name: "widgets"}
		if !linkPattern.MatchString(link) {
			t.Errorf("%s doesn't fit the input's pattern", link)
		}
		if got := parseLink(link); got != want {
			t.Errorf("%s: %+v, want %+v", link, got, want)
		}
	}
	// A repository's name can end in a full stop, so one after it stays.
	if got := parseLink("https://github.com/kelso-test/widgets."); got.Name != "widgets." {
		t.Errorf("a name with a full stop: %+v", got)
	}
}

// A link that names no repository, or whose path the browser changes before it asks, is refused, and nothing is sent for it.
func TestUnfitLinks(t *testing.T) {
	const base = "https://github.com/kelso-test/widgets"
	links := map[string]string{
		base + "/../other/issues/7": linkBadPath, base + "/issues/7/../8": linkBadPath, base + "/./issues/7": linkBadPath,
		base + "/%2e%2e/other": linkBadPath, base + "/.%2E/other": linkBadPath, base + "/%2e/issues/7": linkBadPath,
		base + "//issues/7": linkBadPath, base + "/issues/7//": linkBadPath, base + "//": linkBadPath,
		base + `/..\x`: linkBadPath, base + "/wiki/https://github.com/other/place/issues/7": linkBadPath, base + "/.\t./other": linkBadPath,
	}
	for _, w := range notOwners {
		links["https://github.com/"+w+"/kelso-test"] = linkNoRepo
	}
	links["https://github.com/Orgs/kelso-test/projects/1"] = linkNoRepo
	for link, want := range links {
		if got := parseLink(link).unfit; got != want {
			t.Errorf("%s: %q, want %q", link, got, want)
		}
		if _, err := LinkResolve.Run(nil, LinkIn{Link: link}); err == nil { // a nil Ctx can't send
			t.Errorf("%s was resolved", link)
		}
	}
}
