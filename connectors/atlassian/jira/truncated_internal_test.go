package jira

import (
	"fmt"
	"strings"
	"testing"
)

// An issue whose description mentions more users than maxMentions lists the first and names mentions in truncated
// with how many distinct users it mentions, on the issue and on its search summary; one within the bound has no
// truncated.
func TestIssueMentionsTruncated(t *testing.T) {
	var b strings.Builder
	for i := range maxMentions + 5 {
		fmt.Fprintf(&b, "[~accountid:u%d] [~accountid:u%d] ", i, i)
	}
	desc := b.String()
	is := projectIssue(jIssue{ID: "10001", Key: "K-1", Fields: jIssueFields{Description: &desc}}, "x.atlassian.net")
	if n := is.Truncated["mentions"]; len(is.Mentions) != maxMentions || n == nil || *n != maxMentions+5 {
		t.Errorf("%d mentions, truncated %v", len(is.Mentions), is.Truncated)
	}
	if s := summarise(is); s.Truncated["mentions"] == nil {
		t.Errorf("summary truncated %v", s.Truncated)
	}
	short := "[~accountid:u1]"
	if is := projectIssue(jIssue{ID: "10002", Key: "K-2", Fields: jIssueFields{Description: &short}}, "x.atlassian.net"); is.Truncated != nil {
		t.Errorf("one mention: truncated %v", is.Truncated)
	}
}
