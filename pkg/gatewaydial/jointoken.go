package gatewaydial

import (
	"errors"
	"strings"
)

// MaxJoinTokenLen bounds a join token.
const MaxJoinTokenLen = 256

// ErrJoinToken: the join token is not of the form kelso_join_<id>_<secret>.
var ErrJoinToken = errors.New("gatewaydial: the join token is not of the form kelso_join_<id>_<secret>")

// JoinTokenID returns the id of a join token "kelso_join_<id>_<secret>" as the gateway names it ("join_<id>"),
// which the short authentication string covers.
func JoinTokenID(token string) (string, error) {
	rest, ok := strings.CutPrefix(token, "kelso_join_")
	if !ok || len(token) > MaxJoinTokenLen {
		return "", ErrJoinToken
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || id == "" || secret == "" || !idChars(id) {
		return "", ErrJoinToken
	}
	return "join_" + id, nil
}

func idChars(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}
