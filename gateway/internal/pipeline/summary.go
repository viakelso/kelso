package pipeline

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
)

// MaxSummary caps a call summary, in characters.
const MaxSummary = 200

// summaryKinds are the detectors run over a summary: everything that is a credential or works like one.
var summaryKinds = []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink, screen.KindURLToken, screen.KindCard,
	screen.KindIBAN}

// longRun is a run of token characters long enough to be a key or a hash nobody needs in a summary.
var longRun = regexp.MustCompile(`[A-Za-z0-9+/_=.~-]{32,}`)

// SafeSummary prepares an op summary for the audit log, approval statements and responses. Connector summaries
// interpolate free text the agent wrote (a comment body, a message, a subject): the audit log is append-only and
// approvers read the summary, so nothing in it may be a secret or deceive (12: entries hold summaries and ids,
// never content bodies or secrets). Detected secrets, one-time codes, auth links, URL tokens, card numbers and
// IBANs, and any run of 32 or more token characters, become "[redacted]"; line breaks and tabs become spaces and the
// result is cut to MaxSummary characters. The summary stays raw text: it is display-escaped exactly once, where it is
// shown (the approval view's screen.EscapeLine, the admin's and the CLI's display escaping of raw values), so an
// approver never sees an escape escaped again.
//
// ids are the call's canonical target values (Descriptor.Targets): a long run that is one of them and is shaped as an
// id (idShaped: a UUID, such as a Notion page's) is an id the approval binds and shows anyway, not a key, so it
// stays. Target values the caller chooses as text (a label, an emoji name) aren't ids and are redacted like any run.
func SafeSummary(s string, ids ...string) string {
	if s == "" {
		return ""
	}
	if len(s) > 16*MaxSummary {
		s = s[:16*MaxSummary]
	}
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	at := 0
	for _, sp := range detectors.Detect(s, summaryKinds) {
		if sp.Start < at || sp.End <= sp.Start || sp.End > len(s) {
			if sp.End > at && sp.Start < at && sp.End <= len(s) {
				at = sp.End // overlapping hit: extend the redaction
			}
			continue
		}
		b.WriteString(s[at:sp.Start])
		b.WriteString("[redacted]")
		at = sp.End
	}
	b.WriteString(s[at:])
	out := longRun.ReplaceAllStringFunc(b.String(), func(run string) string {
		for _, id := range ids {
			if strings.EqualFold(run, id) && idShaped.MatchString(run) {
				return run
			}
		}
		return "[redacted]"
	})
	out = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(out)
	if utf8.RuneCountInString(out) > MaxSummary {
		r := []rune(out)
		out = string(r[:MaxSummary-1]) + "…"
	}
	return out
}

// idShaped matches a UUID, with or without its hyphens: the only long runs an op's targets carry as ids (Notion's
// page, database and block ids). A key or a caller's text of 32 hex digits in that spelling would pass too, but only
// as one of the call's own targets, which the approval shows anyway.
var idShaped = regexp.MustCompile(`^(?i:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$`)

// targetIDs are the values of a descriptor's targets, for SafeSummary.
func targetIDs(targets map[string][]string) []string {
	var out []string
	for _, vs := range targets {
		out = append(out, vs...)
	}
	return out
}
