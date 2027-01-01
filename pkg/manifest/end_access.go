package manifest

import (
	"net/url"
	"strings"
)

// EndAccess names the service's manual controls. SingleToken is an optional release-pinned recipe, not an operation.
type EndAccess struct {
	Page         string          `json:"page"`
	Instructions string          `json:"instructions"`
	SingleToken  *SingleTokenEnd `json:"single_token,omitempty"`
}

// SingleTokenEnd describes a request that ends only the broker-issued token it names.
// github_app_token means DELETE with client Basic authentication, an access_token JSON body and confirmation only on 204.
type SingleTokenEnd struct {
	Kind string `json:"kind"`
	URL  string `json:"url"`
}

func (l *linter) endAccess() {
	e := l.m.EndAccess
	if e == nil {
		return
	}
	u, err := url.Parse(e.Page)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(e.Page, "\r\n\t") {
		l.add("end_access.page", "end_access_page", "a public HTTPS help or settings page is required")
	}
	if strings.TrimSpace(e.Instructions) == "" || len(e.Instructions) > 1024 || strings.ContainsAny(e.Instructions, "\r\n\t") {
		l.add("end_access.instructions", "end_access_instructions", "one plain sentence is required")
	}
	if s := e.SingleToken; s != nil {
		l.inSomeFence("end_access.single_token.url", strings.ReplaceAll(s.URL, "{client_id}", "app"))
		if l.m.ID != "github" || s.Kind != "github_app_token" || s.URL != "https://api.github.com/applications/{client_id}/token" {
			l.add("end_access.single_token", "end_access_recipe", "only the GitHub single-token recipe is supported")
		}
	}
}
