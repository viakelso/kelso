package manifest

// oauthToken lints an OAuth variant's scope parameter, token location and token request body (OAuth.ScopeParam,
// OAuth.TokenAt, OAuth.TokenBody). All are fixed sets, and a user_scope request takes its token from /authed_user and the other way round, so a variant can't
// keep a token other than the one its scopes asked for.
func (l *linter) oauthToken(p string, o *OAuth) {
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
