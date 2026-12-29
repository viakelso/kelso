package manifest

import (
	"errors"
	"strconv"
	"strings"
)

// Semver is a manifest version MAJOR.MINOR.PATCH (no pre-release or build parts).
type Semver struct{ Major, Minor, Patch int }

var errSemver = errors.New("manifest: version must be MAJOR.MINOR.PATCH")

// ParseSemver parses a strict MAJOR.MINOR.PATCH version without leading zeros.
func ParseSemver(s string) (Semver, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, errSemver
	}
	var v [3]int
	for i, p := range parts {
		if p == "" || len(p) > 9 || (len(p) > 1 && p[0] == '0') {
			return Semver{}, errSemver
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Semver{}, errSemver
		}
		v[i] = n
	}
	return Semver{v[0], v[1], v[2]}, nil
}

// Compare returns -1, 0 or 1.
func (a Semver) Compare(b Semver) int {
	switch {
	case a.Major != b.Major:
		return sign(a.Major - b.Major)
	case a.Minor != b.Minor:
		return sign(a.Minor - b.Minor)
	default:
		return sign(a.Patch - b.Patch)
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// validPointer reports whether s is an RFC 6901 JSON pointer ("" or "/a/b~1c").
func validPointer(s string) bool {
	if s == "" {
		return true
	}
	if s[0] != '/' || len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '~' && (i+1 >= len(s) || (s[i+1] != '0' && s[i+1] != '1')) {
			return false
		}
	}
	return true
}
