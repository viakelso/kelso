package app

import (
	"strings"
)

// proposeRoutes is the CLI's copy of the change-set allowlist (gateway/internal/changeset/allowlist.go; a test keeps
// the two equal): the only changes --propose records. Anything else is refused before it reaches the draft, so a
// command whose request a change set can never carry (a member, a passkey, a notification destination's secrets)
// never has its body written down.
var proposeRoutes = []string{
	"POST /v1/admin/policies",
	"POST /v1/admin/policies/{version}/activate",
	"PUT /v1/admin/permissions",
	"POST /v1/admin/connections",
	"POST /v1/admin/connections/{connection}/adopt",
	"POST /v1/admin/connections/{connection}/rename",
	"POST /v1/admin/connections/{connection}/ceiling",
	"POST /v1/admin/connections/{connection}/disable",
	"POST /v1/admin/workspace-settings",
	"POST /v1/admin/broker-groups",
	"POST /v1/admin/broker-groups/{group}/settings",
	"POST /v1/admin/broker-groups/{group}/join-tokens",
	"POST /v1/watches",
	"PATCH /v1/watches/{watch}",
	"DELETE /v1/watches/{watch}",
	"POST /v1/watches/{watch}/pause",
	"POST /v1/watches/{watch}/resume",
}

// proposable returns the allowlisted route ("METHOD /template") a request to path matches: the same method, and each
// "{param}" segment matched by one non-empty segment.
func proposable(method, path string) (string, bool) {
	segs := strings.Split(path, "/")
	for _, r := range proposeRoutes {
		m, tmpl, _ := strings.Cut(r, " ")
		if m != method {
			continue
		}
		ts := strings.Split(tmpl, "/")
		if len(ts) != len(segs) {
			continue
		}
		ok := true
		for i, t := range ts {
			if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
				ok = segs[i] != ""
			} else {
				ok = t == segs[i]
			}
			if !ok {
				break
			}
		}
		if ok {
			return r, true
		}
	}
	return "", false
}
