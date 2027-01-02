package manifest

import (
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// oauthToken lints an OAuth variant's scope parameter, token location and token request body (OAuth.ScopeParam,
// OAuth.TokenAt, OAuth.TokenBody). All are fixed sets, and a user_scope request takes its token from /authed_user and
// the other way round, so a variant can't keep a token other than the one its scopes asked for.
func (l *linter) oauthToken(p string, o *OAuth) {
	if o.ScopePrefix != "" && (!strings.HasPrefix(o.ScopePrefix, "https://") || !strings.HasSuffix(o.ScopePrefix, "/")) {
		l.add(p+".scope_prefix", "oauth_scope_prefix", "scope_prefix is the https address of the service's API, with a slash at the end")
	}
	switch o.ScopeParam {
	case "", ScopeParamScope, ScopeParamUser, ScopeParamNone:
	default:
		l.add(p+".scope_param", "oauth_scope_param", "scope_param is scope, user_scope or none")
	}
	switch o.TokenAt {
	case "", TokenAtUser:
	default:
		l.add(p+".token_at", "oauth_token_at", "token_at is the top level (empty) or /authed_user")
	}
	switch o.TokenBody {
	case "", TokenBodyForm, TokenBodyJSON:
	default:
		l.add(p+".token_body", "oauth_token_body", "token_body is form or json")
	}
	if (o.ScopeParam == ScopeParamUser) != (o.TokenAt == TokenAtUser) {
		l.add(p+".token_at", "oauth_token_at", "user_scope and token_at /authed_user go together")
	}
}

// OAuthInFence reports whether a connection with this fence can run the variant: its token URL is in the oauth slot.
// A connector whose fence takes the host from config can so offer a sign-in at one host only (GitLab.com): the token
// URL names that host, and the fence of a connection to any other host doesn't hold it.
func OAuthInFence(o *OAuth, fence map[string][]brokerlocal.FenceEntry) bool {
	t, err := netguard.ParseURL(o.TokenURL)
	return err == nil && brokerlocal.InFence(fence[brokerlocal.SlotOAuth], t)
}

// TokenURLListed reports whether tokenURL is an exact entry of the manifest's oauth fence, for a template that takes
// config with one of the config's well-known hosts.
func TokenURLListed(m Manifest, tokenURL string) bool {
	t, err := netguard.ParseURL(tokenURL)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(m.Fence[brokerlocal.SlotOAuth], func(tpl string) bool {
		return !strings.HasSuffix(tpl, "/") && templateHolds(m, tpl, t)
	})
}

// templateHolds reports whether a fence template holds t, filled with a sample value or with a well-known host of the
// config (a pattern with "*." names no single host and is left out).
func templateHolds(m Manifest, tpl string, t netguard.Target) bool {
	values := []string{"x"}
	for _, f := range m.Config {
		for _, h := range f.WellKnown {
			if !strings.HasPrefix(h, "*.") {
				values = append(values, h)
			}
		}
	}
	return slices.ContainsFunc(values, func(v string) bool {
		e, err := fillTemplate(tpl, func(string) (string, error) { return v, nil })
		return err == nil && brokerlocal.EntryHolds(e, t)
	})
}
