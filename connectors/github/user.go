package github

import (
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// --- service shapes (what the GitHub REST API returns) ---

type ghUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
	Type  string `json:"type"`
}

// --- github.user.get ---

// UserIn is the input of github.user.get.
type UserIn struct{}

// User is the account a credential belongs to.
type User struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name,omitempty"`
	Type  string `json:"type"`
	// TokenScopes are a classic or OAuth app token's scopes (GitHub's X-OAuth-Scopes); absent for fine-grained
	// tokens, which have none.
	TokenScopes []string `json:"token_scopes,omitempty"`
	// TokenExpires is the token's expiry as GitHub states it, when it has one.
	TokenExpires string `json:"token_expires,omitempty"`
	// Truncated: token_scopes past 64, or a scope longer than 64 characters (a fixed bound on a header).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// UserGet reads the authenticated user. Its request is the manifest's account probe.
var UserGet = kit.Op[UserIn, User]{
	ID: "github.user.get", Version: 1, Title: "Get the authenticated user", Summary: "Read the GitHub account of {connection}",
	Run: func(ctx kit.Ctx, _ UserIn) (User, error) {
		resp, err := doRaw(ctx, request(ctx, "GET", "/user"))
		if err != nil {
			return User{}, err
		}
		var u ghUser
		if err := decode(ctx, resp, &u); err != nil {
			return User{}, err
		}
		out := User{ID: u.ID, Login: u.Login, Name: u.Name, Type: u.Type}
		out.TokenScopes = scopes(resp.Header.Get("X-OAuth-Scopes"), &out.Truncated)
		out.TokenExpires = kit.Scrub(resp.Header.Get("GitHub-Authentication-Token-Expiration"), 40)
		return out, nil
	},
}

// scopes splits GitHub's X-OAuth-Scopes header ("repo, read:org"); nil when it is absent. It keeps up to
// maxScopes of at most maxScopeLen bytes each (a bound on a header kelso echoes) and cuts token_scopes past them.
func scopes(h string, cut *kit.Truncated) []string {
	var out []string
	total := 0
	for s := range strings.SplitSeq(h, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		total++
		if len(s) <= maxScopeLen && len(out) < maxScopes {
			out = append(out, s)
		}
	}
	if len(out) < total {
		cut.Cut("token_scopes", total)
	}
	return out
}

const maxScopes, maxScopeLen = 64, 64
