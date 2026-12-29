package jira

import (
	"net/url"

	"viakelso.com/kelso/connectors/kit"
)

var _ kit.SelfActor = IssueChanged{}

// IsSelf implements kit.SelfActor. The connection's account is the probe's /self, the account's REST URL
// ("https://<site>/rest/api/2/user?accountId=<id>" on Cloud, "…?username=<name>" on Data Center), while an event
// names its actor as ops take a user: the accountId on Cloud, the user name on Data Center (jUser.id). The actor
// is the account when the URL's one accountId, or else its one username, equals it exactly. A URL with neither,
// or with a parameter given twice, matches nothing.
func (IssueChanged) IsSelf(account, actor string) bool {
	id, ok := selfID(account)
	return ok && actor != "" && actor == id
}

// selfID returns the id ops take for the connection's account (its /self URL): the URL's one accountId, or else its
// one username. ok is false when the URL doesn't parse, has neither, has the one it uses given twice, or that one
// is empty: the account is then unknown, and nothing may be claimed about it either way.
func selfID(account string) (id string, ok bool) {
	u, err := url.Parse(account)
	if err != nil {
		return "", false
	}
	q := u.Query()
	for _, name := range []string{"accountId", "username"} {
		switch vs := q[name]; len(vs) {
		case 0:
			continue
		case 1:
			return vs[0], vs[0] != ""
		default:
			return "", false
		}
	}
	return "", false
}
