package oauth

import (
	"encoding/json"
	"slices"

	"viakelso.com/kelso/pkg/manifest"
)

// A variant may ask for its scopes in another parameter and keep a token that its answer holds below the top
// level (manifest.OAuth.ScopeParam and TokenAt): Slack's v2 flow grants a user token for
// the scopes in user_scope and answers it under authed_user, next to a bot token at the top level when bot scopes
// were asked too. The variant keeps only the token it declares: the other is never decoded, stored or logged.

// scopeParam is the authorization request parameter the variant's scopes go in (manifest.ScopeParamNone: none).
func scopeParam(o *manifest.OAuth) string {
	switch o.ScopeParam {
	case manifest.ScopeParamUser, manifest.ScopeParamNone:
		return o.ScopeParam
	}
	return manifest.ScopeParamScope
}

// userAnswer is a code exchange answer whose token is under authed_user. The top level's own token fields are not
// decoded.
type userAnswer struct {
	Error      string       `json:"error"`
	OK         *bool        `json:"ok"`
	AuthedUser *tokenAnswer `json:"authed_user"`
}

// decodeAnswer decodes a token endpoint answer: at the variant's TokenAt for a code exchange, at the top level
// otherwise (a refresh answers the refreshed token there). A nested answer's error and ok are the top level's.
func decodeAnswer(raw []byte, o *manifest.OAuth, exchange bool) (tokenAnswer, error) {
	if !exchange || o.TokenAt != manifest.TokenAtUser {
		var ans tokenAnswer
		err := json.Unmarshal(raw, &ans)
		return ans, err
	}
	var u userAnswer
	if err := json.Unmarshal(raw, &u); err != nil {
		if u.AuthedUser != nil {
			clearString(&u.AuthedUser.AccessToken)
			clearString(&u.AuthedUser.RefreshToken)
		}
		return tokenAnswer{}, err
	}
	var ans tokenAnswer
	if u.AuthedUser != nil {
		ans = *u.AuthedUser
	}
	ans.Error, ans.OK = u.Error, u.OK
	return ans, nil
}

// oauthVariant is the manifest's oauth2 auth variant with id, or false.
func oauthVariant(m manifest.Manifest, id string) (*manifest.OAuth, bool) {
	for _, v := range m.Auth.Variants {
		if v.ID == id && v.Kind == manifest.AuthOAuth2 && v.OAuth != nil {
			return v.OAuth, true
		}
	}
	return nil, false
}

// chooseVariant picks the oauth2 variant an authorization runs and returns its id. A named variant must be an
// oauth2 variant of the manifest (false otherwise). Without a name: the first oauth2 variant whose scope list holds
// every requested scope, so a manifest with a bot and a user variant (Slack) runs the user variant for a request
// that names a scope only it lists; no scopes, or scopes no variant holds, run the first (first, whose scopes
// Begin then checks).
func chooseVariant(m manifest.Manifest, name string, scopes []string, first *manifest.OAuth) (string, *manifest.OAuth, bool) {
	if name != "" {
		o, ok := oauthVariant(m, name)
		return name, o, ok
	}
	firstID := ""
	for _, v := range m.Auth.Variants {
		if v.Kind != manifest.AuthOAuth2 || v.OAuth == nil {
			continue
		}
		if firstID == "" {
			firstID = v.ID
		}
		if len(scopes) == 0 {
			break
		}
		all := true
		for _, s := range scopes {
			all = all && slices.Contains(v.OAuth.Scopes, s)
		}
		if all {
			return v.ID, v.OAuth, true
		}
	}
	return firstID, first, true
}

// beyondVariant lists the granted scopes a user-token variant (token_at /authed_user) doesn't list, at most 8: such
// a token is wider than the variant the admin chose (Slack user scopes accumulate per app and user), and Complete
// refuses it. Other variants answer what was asked and are not checked here.
func beyondVariant(o *manifest.OAuth, granted []string) []string {
	if o.TokenAt != manifest.TokenAtUser {
		return nil
	}
	var out []string
	for _, s := range granted {
		if !slices.Contains(o.Scopes, s) && len(out) < 8 {
			out = append(out, s)
		}
	}
	return out
}

// ownNames returns the scopes that some sign-in of the connector lists, and "others" for the rest: those are the service's
// own text, which no answer repeats.
func ownNames(m manifest.Manifest, scopes []string) []string {
	var out []string
	others := false
	for _, s := range scopes {
		if slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.OAuth != nil && slices.Contains(v.OAuth.Scopes, s) }) {
			out = append(out, s)
		} else {
			others = true
		}
	}
	if others {
		out = append(out, "others")
	}
	return out
}
