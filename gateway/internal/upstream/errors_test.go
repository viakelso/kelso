package upstream

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// A provider's error code is audited as given when it keeps to RFC 6749 §5.2's characters, and as one fixed word
// otherwise, so a hostile answer can't put arbitrary text in the audit log.
func TestErrorCode(t *testing.T) {
	for in, want := range map[string]string{
		"invalid_request":       "invalid_request",
		"":                      "invalid_error_code",
		"a\nb":                  "invalid_error_code",
		`quo"te`:                "invalid_error_code",
		`back\slash`:            "invalid_error_code",
		"ünïcode":               "invalid_error_code",
		strings.Repeat("x", 64): strings.Repeat("x", 64),
		strings.Repeat("x", 65): "invalid_error_code",
	} {
		if got := errorCode(in); got != want {
			t.Errorf("errorCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// The admin's extra scopes go with every purpose, beside openid; offline_access only with a sign-in or a link.
func TestScopeCarriesExtraScopes(t *testing.T) {
	s := &Service{}
	p := Provider{Settings: Settings{OfflineAccess: true, ExtraScopes: []string{"urn:example:org:id:42", "profile"}}}
	for purpose, want := range map[core.UpstreamPurpose]string{
		core.UpstreamSignIn:  "openid offline_access urn:example:org:id:42 profile",
		core.UpstreamLink:    "openid offline_access urn:example:org:id:42 profile",
		core.UpstreamConfirm: "openid urn:example:org:id:42 profile",
	} {
		if got := s.scope(p, purpose); got != want {
			t.Errorf("%s: scope %q, want %q", purpose, got, want)
		}
	}
	if got := s.scope(Provider{}, core.UpstreamSignIn); got != "openid" {
		t.Errorf("no extra scopes: %q", got)
	}
}

// Extra scopes are scope tokens; openid and offline_access are kelso's own to ask for.
func TestCleanScopes(t *testing.T) {
	if got, err := cleanScopes([]string{"a:b", "c", "a:b"}); err != nil || strings.Join(got, " ") != "a:b c" {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := cleanScopes([]string{}); err != nil || got != nil {
		t.Fatalf("empty: %v %v", got, err)
	}
	for _, bad := range []string{"", "two words", `quo"te`, `back\slash`, "openid", "offline_access", "ünï", strings.Repeat("x", 257)} {
		if _, err := cleanScopes([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Any change of the extra scopes widens: a scope may pick whom the provider signs in.
func TestExtraScopesWiden(t *testing.T) {
	cur := Provider{Settings: Settings{ExtraScopes: []string{"a", "b"}}}
	for _, c := range []struct {
		next  []string
		widen bool
	}{{[]string{"b", "a"}, false}, {[]string{"a"}, true}, {nil, true}, {[]string{"a", "b", "c"}, true}} {
		next := Provider{Settings: Settings{ExtraScopes: c.next}}
		if got := slices.Contains(widens(cur, next, false), "extra_scopes"); got != c.widen {
			t.Errorf("%v → %v: widens %v", cur.Settings.ExtraScopes, c.next, got)
		}
	}
}
