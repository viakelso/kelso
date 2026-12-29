package view

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	sdkview "viakelso.com/kelso/sdk/go/view"
)

// Header is the request header that carries a view.
const Header = sdkview.Header

// Parse decodes a request's Kelso-View header values (sdk/go/view.FromHeader: canonical JCS, at most 4 KiB, one
// header) and cleans the note. ok is false when the request carries no view: no narrowing applies then. A view that
// doesn't decode is an error; the caller refuses the request rather than ignoring a view it can't read.
func Parse(values []string) (v View, ok bool, err error) {
	v, err = sdkview.FromHeader(values)
	if errors.Is(err, sdkview.ErrNoView) {
		return View{}, false, nil
	}
	if err != nil {
		return View{}, false, err
	}
	v.Note = CleanNote(v.Note)
	return v, true, nil
}

// CleanNote makes a view's note safe to show a model as tool metadata, as the gateway cleans connector text
// (CleanText), at most sdkview.MaxNote characters.
func CleanNote(s string) string { return CleanText(s, sdkview.MaxNote) }

// MaxIdentity bounds an account's identity (the account at the service, as its broker reported it) wherever it is
// stored or shown.
const MaxIdentity = 64

// framing matches what could frame an instruction inside an identity: angle-bracket tags, markdown headings and
// code fences.
var framing = regexp.MustCompile("<[^<>]*>|[<>]|#+\\s|`+")

// CleanIdentity makes an account's identity safe to store and to show a model or a person: the service chose it,
// not an administrator, so beyond CleanText it loses anything that looks like instruction framing and is cut at
// MaxIdentity characters. It is mcpserver's rule for identities, and the gateway's when it stores one.
func CleanIdentity(s string) string {
	s = CleanText(s, 1000) // one line first: a heading after a newline is then mid-line
	s = framing.ReplaceAllString(s, " ")
	return CleanText(s, MaxIdentity)
}

// AccountKind is a broker-reported account kind as the gateway stores it (06 Identity probe): "person" or
// "bot", nil for anything else (unknown, which counts as a person).
func AccountKind(s string) *string {
	if s != "person" && s != "bot" {
		return nil
	}
	return &s
}

// OptionalIdentity is CleanIdentity, nil when nothing is left.
func OptionalIdentity(s string) *string {
	if s = CleanIdentity(s); s == "" {
		return nil
	}
	return &s
}

// CleanText makes untrusted text (a view's note, an account's identity as its broker reported it) safe to show a
// model or a person: one line (runs of white space become one space), without control, format or private-use
// characters (bidi overrides, zero-width characters, invalid UTF-8), and at most max characters, an ellipsis
// marking a cut. It is mcpserver's rule for connector text.
func CleanText(s string, max int) string {
	var b strings.Builder
	n, space := 0, false
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
			continue
		}
		if n >= max {
			b.WriteString("…")
			break
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// Source is the setting that supplied a view's default account (defaults_from).
type Source = sdkview.Source

// Sources of a default, as CallAccount.chosen_by reports them.
const (
	SourceEnv     = sdkview.SourceEnv
	SourceFolder  = sdkview.SourceFolder
	SourceProfile = sdkview.SourceProfile
)
