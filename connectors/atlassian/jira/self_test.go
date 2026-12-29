package jira_test

import (
	"testing"

	"viakelso.com/kelso/connectors/atlassian/jira"
)

func TestIssueChangedIsSelf(t *testing.T) {
	k := jira.IssueChanged{}
	cases := []struct {
		account, actor string
		want           bool
	}{
		{"https://site.example/rest/api/2/user?accountId=5b10ac8d82e05b22cc7d4ef5", "5b10ac8d82e05b22cc7d4ef5", true},
		{"https://jira.example/rest/api/2/user?username=alice", "alice", true},
		{"https://site.example/rest/api/2/user?accountId=5b10", "5b1", false},
		{"https://site.example/rest/api/2/user?accountId=5b10", "", false},
		{"https://site.example/rest/api/2/user?accountId=a&accountId=b", "a", false},
		{"https://site.example/rest/api/2/user?accountId=&username=a", "", false},
		{"https://site.example/rest/api/2/user", "", false},
		{"https://site.example/rest/api/2/user?key=alice", "alice", false},
		{"%zz", "alice", false},
		{"alice", "alice", false},
	}
	for _, c := range cases {
		if got := k.IsSelf(c.account, c.actor); got != c.want {
			t.Errorf("IsSelf(%q, %q) = %v", c.account, c.actor, got)
		}
	}
}

func FuzzIssueChangedIsSelf(f *testing.F) {
	f.Add("https://site.example/rest/api/2/user?accountId=x", "x")
	f.Fuzz(func(t *testing.T, account, actor string) {
		if (jira.IssueChanged{}).IsSelf(account, actor) && actor == "" {
			t.Fatal("an empty actor is never the account")
		}
	})
}
