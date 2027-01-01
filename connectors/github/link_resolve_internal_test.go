package github

import "testing"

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

		base + "/issues/7#discussion_r701":                    {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment-x":                     {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment-99999999999999999999":  {kind: linkIssue, number: 7},
		base + "/issues/7#issuecomment--5":                    {kind: linkIssue, number: 7},
		base + "/issues":                                      {kind: linkOther},
		base + "/issues/0":                                    {kind: linkOther},
		base + "/issues/2147483648":                           {kind: linkOther},
		base + "/issues/%37":                                  {kind: linkOther},
		base + "/blob/main/issues/7":                          {kind: linkOther},
		base + "?to=https://github.com/other/place/issues/7":  {kind: linkRepo},
		base + "#https://github.com/other/place/pull/7":       {kind: linkRepo},
		base + "/wiki/https://github.com/other/place/issues/": {kind: linkOther},
	} {
		want.RepoRef = RepoRef{Owner: "kelso-test", Name: "widgets"}
		if got := parseLink(link); got != want {
			t.Errorf("%s: %+v, want %+v", link, got, want)
		}
	}
}
