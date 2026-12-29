package mailwire

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strconv"
	"strings"
)

// Intake connections (32 Forwarding-only intake). A connection with ConfigTrustedAuthserv set takes only mail
// that came through one of the owner's forwarders, proven by the receiving server's own Authentication-Results
// (RFC 8601). The broker applies CheckIntake to every message a verb would name (polls, searches, fetches), so mail
// the check withholds never reaches the gateway; the connector applies it again to report how a message passed.
const (
	// ConfigTrustedAuthserv is the receiving server's authserv-id; set, the connection is an intake connection.
	ConfigTrustedAuthserv = "trusted_authserv_id"
	// ConfigForwarders lists the forwarders whose forwarded mail is accepted, comma-separated: a forwarding
	// mailbox's address (local@domain), a domain whose every server is the owner's (example), or such a domain
	// and its subdomains (*.example). See CheckIntake for what each proves.
	ConfigForwarders = "forwarders"
	// ConfigForwarderSealers lists, comma-separated, the domains whose ARC set is the forwarder's own when a forward
	// was proven by its mailbox's envelope (Gmail's google.com, Microsoft's microsoft.com): sender_auth is read from
	// the newest set only when one of them sealed it. It proves nothing by itself.
	ConfigForwarderSealers = "forwarder_sealers"
	// ConfigUnverified says what happens to mail that didn't pass: UnverifiedHold (default), UnverifiedMark or
	// UnverifiedDrop.
	ConfigUnverified = "unverified"

	UnverifiedHold = "hold"
	UnverifiedMark = "mark"
	UnverifiedDrop = "drop"
)

// Intake is a parsed intake setting.
type Intake struct {
	AuthservID string   // lower case
	Forwarders []string // lower case: local@domain, domain or *.domain
	Sealers    []string // lower case: domain or *.domain (forwarder_sealers)
	Unverified string   // hold, mark or drop
}

// ParseIntake reads the intake settings of a connection's config. ok is false for a connection that is not an
// intake connection (no trusted_authserv_id). An unknown unverified value is read as hold, the default: a typo
// never delivers what the check withholds.
func ParseIntake(config map[string]string) (Intake, bool) {
	id := strings.ToLower(strings.TrimSpace(config[ConfigTrustedAuthserv]))
	if id == "" {
		return Intake{}, false
	}
	in := Intake{AuthservID: id, Unverified: UnverifiedHold}
	in.Forwarders = entries(config[ConfigForwarders], true)
	in.Sealers = entries(config[ConfigForwarderSealers], false)
	switch v := strings.ToLower(strings.TrimSpace(config[ConfigUnverified])); v {
	case UnverifiedMark, UnverifiedDrop:
		in.Unverified = v
	}
	return in, true
}

// entries reads a comma-separated list of forwarder entries, lower case. A wildcard needs a domain of two labels at
// least ("*.example.org"): "*" or "*.org" would take a whole top-level domain. A mailbox address is kept only where
// mailboxes are.
func entries(v string, mailboxes bool) []string {
	var out []string
	for d := range strings.SplitSeq(v, ",") {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".<>")
		if base, wild := strings.CutPrefix(d, "*."); wild && !strings.Contains(strings.Trim(base, "."), ".") {
			continue
		}
		if d == "" || d == "*" || (!mailboxes && strings.Contains(d, "@")) {
			continue
		}
		out = append(out, d)
	}
	return out
}

// Withholds reports whether mail that fails the check is withheld from reads and events (hold and drop).
func (in Intake) Withholds() bool { return in.Unverified != UnverifiedMark }

// AuthResult is one method's result as a server recorded it.
type AuthResult struct {
	Result string `json:"result"`           // pass, fail, softfail, neutral, none, temperror, permerror, policy
	Domain string `json:"domain,omitempty"` // dkim: header.d; spf: the smtp.mailfrom domain; dmarc: header.from
}

// SenderAuth is the original sender's authentication as the forwarder saw it: the ARC-Authentication-Results of the
// forwarder's own ARC set, the newest set the receiving server verified. Source "arc" when that set says, "unknown"
// otherwise.
type SenderAuth struct {
	Source string      `json:"source"`
	DKIM   *AuthResult `json:"dkim,omitempty"`
	SPF    *AuthResult `json:"spf,omitempty"`
	DMARC  *AuthResult `json:"dmarc,omitempty"`
}

// Verdict is CheckIntake's answer for one message.
type Verdict struct {
	Verified   bool
	Via        string // "envelope", "arc" or "dkim" when Verified
	Forwarder  string // the forwarders entry that proved it
	SenderAuth SenderAuth
	// Reason says why a message that is not Verified failed the check (HeldNoTrusted, HeldNotForwarded); "" when
	// Verified.
	Reason string
}

// Why a message failed the intake check (Verdict.Reason), as the owner's held mail view shows it.
const (
	// HeldNoTrusted: the message has no Authentication-Results header of the receiving server's own authserv-id
	// (trusted_authserv_id), or its header section doesn't parse: nothing the receiver verified can be read.
	HeldNoTrusted = "no_trusted_results"
	// HeldNotForwarded: the receiver's results hold none of CheckIntake's proofs of forwarding by one of the
	// forwarders (envelope, arc or dkim).
	HeldNotForwarded = "not_forwarded"
)

// maxAuthHeaders bounds the Authentication-Results and ARC headers read from one message; a message with more is
// read up to the bound (the trusted header is the topmost, so a flood below it changes nothing).
const maxAuthHeaders = 64

// CheckIntake checks one message's header section against an intake setting. Only the topmost
// Authentication-Results header carrying in.AuthservID is trusted: the receiving server adds its own at the top and
// removes others claiming its id (RFC 8601 5), so a copy further down is the sender's text. The header's position
// is the trust anchor for the ARC sets too: a set whose ARC-Seal stands above the trusted header was added after
// the receiver's verdict (the receiver's own seal), and every set below it is part of the chain the receiver
// verified.
//
// A message passes on one of three proofs, each read from the trusted header only:
//
//   - envelope, for a forwarder entry that is a mailbox address (local@domain): spf=pass for an envelope sender
//     (smtp.mailfrom) that is that mailbox's subaddress, local+tag@domain (RFC 5233), local part and domain exact.
//     A provider's auto-forwarding sends from such an address (Gmail local+caf_=…, Microsoft's SRS local+SRS=…),
//     while the mailbox's own mail goes out from the bare address, and no other account of the provider is given
//     that envelope. This is the proof that names one mailbox.
//   - arc, for a forwarder entry that is a domain: arc=pass, the newest ARC set below the trusted header sealed by
//     that domain, and that set's ARC-Authentication-Results recording a verdict on the message as it reached the
//     forwarder (a dkim, spf or dmarc result). A seal with no inbound verdict is a sender's own outbound seal (Gmail
//     seals its web mail with arc=none only), not a forward.
//   - dkim, for a forwarder entry that is a domain: dkim=pass for that domain and spf=pass for an envelope sender
//     at that domain.
//
// A domain entry matches that domain exactly; "*.example" matches example and its subdomains. Nothing else in the
// message counts: no text below the trusted header (an ARC set's results claiming the receiver's id included) can
// move the check to another set.
func CheckIntake(header []byte, in Intake) Verdict {
	v := Verdict{SenderAuth: SenderAuth{Source: "unknown"}, Reason: HeldNoTrusted}
	fields, ok := parseFields(header)
	if !ok || in.AuthservID == "" {
		return v
	}
	var trusted *authResults
	below := 0 // the index of the first field below the trusted header
	n := 0
	for i, f := range fields {
		if f.name != "Authentication-Results" {
			continue
		}
		if n++; n > maxAuthHeaders {
			break
		}
		ar, ok := parseAuthResults(f.value)
		if !ok {
			if strings.Contains(strings.ToLower(f.value), in.AuthservID) {
				// Possibly the receiver's own header, broken by text the sender controls: never read past it to
				// a copy further down.
				return v
			}
			continue
		}
		if ar.authserv == in.AuthservID {
			trusted, below = &ar, i+1
			break
		}
	}
	if trusted == nil {
		return v
	}
	v.Reason = HeldNotForwarded
	seals := arcSets(fields[below:])
	newest := 0
	for i := range seals {
		newest = max(newest, i)
	}
	// The newest set of the chain the receiver verified: the last sealer before the receiver.
	last, haveLast := seals[newest]
	arcPass := false
	if r := trusted.first("arc"); r != nil && r.result == "pass" {
		arcPass = true
	}
	// The envelope sender counts only as the receiver verified it: an spf=pass for smtp.mailfrom (a receiver may
	// record an spf result for smtp.helo too, in any order).
	// One message has one envelope sender: a header naming two (whatever their results) doesn't read as the
	// receiver wrote it, and no envelope counts.
	var mailFroms []string
	envelopes := map[string]bool{}
	for _, r := range trusted.all("spf") {
		mf := strings.ToLower(strings.Trim(strings.TrimSpace(r.props["smtp.mailfrom"]), "<>"))
		if mf == "" {
			continue
		}
		envelopes[mf] = true
		if r.result == "pass" {
			mailFroms = append(mailFroms, mf)
		}
	}
	if len(envelopes) > 1 {
		mailFroms = nil
	}
	for _, mf := range mailFroms {
		if f := forwarderMailbox(in.Forwarders, mf); f != "" {
			v.Verified, v.Via, v.Forwarder = true, "envelope", f
			break
		}
	}
	if !v.Verified && arcPass && haveLast && last.inbound() {
		if f := forwarderDomain(in.Forwarders, last.domain); f != "" {
			v.Verified, v.Via, v.Forwarder = true, "arc", f
		}
	}
	for _, mf := range mailFroms {
		if v.Verified {
			break
		}
		if f := forwarderDomain(in.Forwarders, domainOf(mf)); f != "" {
			for _, r := range trusted.all("dkim") {
				d := r.props["header.d"]
				if d == "" {
					d = domainOf(r.props["header.i"])
				}
				if r.result == "pass" && forwarderDomain(in.Forwarders, d) != "" {
					v.Verified, v.Via, v.Forwarder = true, "dkim", f
					break
				}
			}
		}
	}
	if !v.Verified {
		return v
	}
	v.Reason = ""
	// The original sender's results as the forwarder recorded them: the ARC-Authentication-Results of the newest
	// set the receiver verified, when it is the forwarder's own: on the arc proof, the set that proved it; on the
	// envelope proof, a set sealed by one of forwarder_sealers (a forwarder that doesn't seal leaves an upstream set
	// newest, which anyone may have sealed with any results). An older set says nothing the forwarder vouched for:
	// it may have been copied from another message.
	own := v.Via == "arc" || (v.Via == "envelope" && forwarderDomain(in.Sealers, last.domain) != "")
	if arcPass && haveLast && last.aar != nil && own {
		sa := SenderAuth{Source: "arc"}
		if r := last.aar.first("dkim"); r != nil {
			d := r.props["header.d"]
			if d == "" {
				d = domainOf(r.props["header.i"])
			}
			sa.DKIM = &AuthResult{Result: r.result, Domain: d}
		}
		if r := last.aar.first("spf"); r != nil {
			sa.SPF = &AuthResult{Result: r.result, Domain: domainOf(r.props["smtp.mailfrom"])}
		}
		if r := last.aar.first("dmarc"); r != nil {
			sa.DMARC = &AuthResult{Result: r.result, Domain: domainOf(r.props["header.from"])}
		}
		v.SenderAuth = sa
	}
	return v
}

// field is one header field: its canonical name and its value, folding removed.
type field struct {
	name, value string
}

// parseFields reads a header section into its fields in order; ok is false when any of it doesn't parse: a line
// that is no field, a field name outside printable ASCII or with whitespace before the colon, a section that
// starts with a continuation line.
func parseFields(header []byte) ([]field, bool) {
	b := header
	if !bytes.HasSuffix(b, []byte("\r\n\r\n")) && !bytes.HasSuffix(b, []byte("\n\n")) {
		b = append(append([]byte(nil), b...), "\r\n\r\n"...)
	}
	if len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		return nil, false
	}
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(b)))
	var out []field
	for {
		line, err := r.ReadContinuedLine()
		if err != nil {
			return nil, false
		}
		if line == "" {
			return out, true
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" {
			return nil, false
		}
		for i := range len(name) {
			if c := name[i]; c <= ' ' || c >= 0x7f {
				return nil, false
			}
		}
		out = append(out, field{name: textproto.CanonicalMIMEHeaderKey(name), value: strings.TrimLeft(value, " \t")})
	}
}

// forwarderDomain returns the domain entry of forwarders that d is ("example") or falls under ("*.example": the
// domain and its subdomains), "" when none. A mailbox entry (local@domain) never matches a domain: a provider's
// domain sends for every account it hosts.
func forwarderDomain(forwarders []string, d string) string {
	d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
	if d == "" {
		return ""
	}
	for _, f := range forwarders {
		if strings.Contains(f, "@") {
			continue
		}
		if base, wild := strings.CutPrefix(f, "*."); wild {
			if d == base || strings.HasSuffix(d, "."+base) {
				return f
			}
		} else if d == f {
			return f
		}
	}
	return ""
}

// forwarderMailbox returns the mailbox entry (local@domain) of forwarders whose subaddress addr is
// (local+tag@domain, a tag of at least one character), "" when none. The bare address is the mailbox's own mail,
// not a forward.
func forwarderMailbox(forwarders []string, addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return ""
	}
	local, dom := addr[:at], strings.Trim(addr[at+1:], ".")
	for _, f := range forwarders {
		fl, fd, ok := strings.Cut(f, "@")
		if !ok || fl == "" || fd != dom {
			continue
		}
		if tag, ok := strings.CutPrefix(local, fl+"+"); ok && tag != "" {
			return f
		}
	}
	return ""
}

// domainOf returns the domain of an address ("bounce@x.example", "@x.example") or a bare domain, lower case.
func domainOf(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return strings.Trim(s, ".<>")
}

// arcSet is one ARC set's parts this check reads.
type arcSet struct {
	domain string       // the ARC-Seal's d=
	aar    *authResults // its ARC-Authentication-Results, without the i= tag
}

// inbound reports whether the set's ARC-Authentication-Results record a verdict on the message as it reached the
// sealer (a dkim, spf or dmarc result): what a forwarder records, and what a sender sealing its own outbound mail
// has nothing to say about.
func (s arcSet) inbound() bool {
	if s.aar == nil {
		return false
	}
	for _, r := range s.aar.results {
		if r.method == "dkim" || r.method == "spf" || r.method == "dmarc" {
			return true
		}
	}
	return false
}

// arcSets reads the ARC sets of fields by instance (i=1…). A set whose instance repeats is dropped: a valid chain
// has one of each, and arc=pass from the trusted server already says the chain is valid.
func arcSets(fields []field) map[int]arcSet {
	out := map[int]arcSet{}
	dup := map[int]bool{}
	seals, results := 0, 0
	for _, f := range fields {
		switch f.name {
		case "Arc-Seal":
			if seals++; seals > maxAuthHeaders {
				continue
			}
			tags := tagList(f.value)
			i, err := strconv.Atoi(tags["i"])
			if err != nil || i < 1 || i > 50 {
				continue
			}
			s, ok := out[i]
			if ok && s.domain != "" {
				dup[i] = true
			}
			s.domain = strings.ToLower(tags["d"])
			out[i] = s
		case "Arc-Authentication-Results":
			if results++; results > maxAuthHeaders {
				continue
			}
			inst, rest, ok := strings.Cut(f.value, ";")
			if !ok {
				continue
			}
			k, val, _ := strings.Cut(strings.TrimSpace(inst), "=")
			i, err := strconv.Atoi(strings.TrimSpace(val))
			if strings.TrimSpace(k) != "i" || err != nil || i < 1 || i > 50 {
				continue
			}
			ar, ok := parseAuthResults(rest)
			if !ok {
				continue
			}
			s := out[i]
			if s.aar != nil {
				dup[i] = true
			}
			s.aar = &ar
			out[i] = s
		}
	}
	for i, s := range out {
		if dup[i] || s.domain == "" {
			delete(out, i) // a repeated instance, or results without a seal
		}
	}
	return out
}

// tagList parses a DKIM-style tag list ("i=1; a=rsa-sha256; d=example.com"); folding whitespace is removed.
func tagList(s string) map[string]string {
	out := map[string]string{}
	for part := range strings.SplitSeq(s, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if _, seen := out[k]; !seen {
			out[k] = strings.Join(strings.Fields(v), "")
		}
	}
	return out
}

// authResults is a parsed Authentication-Results value.
type authResults struct {
	authserv string
	results  []methodResult
}

type methodResult struct {
	method string // lower case, without a version
	result string // lower case
	props  map[string]string
}

func (a authResults) first(method string) *methodResult {
	for i := range a.results {
		if a.results[i].method == method {
			return &a.results[i]
		}
	}
	return nil
}

func (a authResults) all(method string) []methodResult {
	var out []methodResult
	for _, r := range a.results {
		if r.method == method {
			out = append(out, r)
		}
	}
	return out
}

// maxResults bounds the results read from one header.
const maxResults = 32

// parseAuthResults parses an Authentication-Results value (RFC 8601 2.2): the authserv-id, an optional version,
// then ";"-separated results "method[/version]=result [reason=…] [ptype.property=value …]". Comments are removed and
// quoted strings kept as one token. ok is false when there is no authserv-id.
func parseAuthResults(s string) (authResults, bool) {
	toks, ok := authTokens(s)
	if !ok || len(toks) == 0 || toks[0] == ";" {
		return authResults{}, false
	}
	out := authResults{authserv: strings.ToLower(toks[0])}
	var cur *methodResult
	for _, t := range toks[1:] {
		if t == ";" {
			cur = nil
			continue
		}
		k, v, eq := strings.Cut(t, "=")
		if !eq {
			continue // the version after the authserv-id, or "none"
		}
		k = strings.ToLower(k)
		if cur == nil {
			if len(out.results) >= maxResults {
				break
			}
			m, _, _ := strings.Cut(k, "/")
			if !methodName(m) {
				// A property where a method belongs ("smtp.mailfrom=…" right after a ";"): the header doesn't
				// read as the receiver wrote it, so none of it is read.
				return authResults{}, false
			}
			out.results = append(out.results, methodResult{method: m, result: strings.ToLower(v), props: map[string]string{}})
			cur = &out.results[len(out.results)-1]
			continue
		}
		if _, seen := cur.props[k]; !seen {
			cur.props[k] = v
		}
	}
	return out, true
}

// methodName reports whether m is an authentication method's name (RFC 8601 2.2: a Keyword, letters, digits and
// "-"; "x-" names included), lower case.
func methodName(m string) bool {
	if m == "" {
		return false
	}
	for i := range len(m) {
		c := m[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// authTokens splits a header value into tokens: words (a "key=value" pair is one token, with "=" allowed to stand
// apart by spaces), quoted strings (unquoted) and ";". Comments (nested parentheses) are dropped. ok is false for an
// unterminated quote or comment.
func authTokens(s string) ([]string, bool) {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '(':
			// A quoted string inside a comment is read whole: a receiver writes the envelope sender into its
			// comment as the sender gave it ("domain of \"a)b; spf=pass …\"@x designates …"), and a parenthesis
			// in that quoted local part must not end the comment, or the rest is read as results of their own.
			depth := 1
			for i++; i < len(s) && depth > 0; i++ {
				switch s[i] {
				case '\\':
					i++
				case '"':
					for i++; i < len(s) && s[i] != '"'; i++ {
						if s[i] == '\\' {
							i++
						}
					}
					if i >= len(s) {
						return nil, false
					}
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth > 0 {
				return nil, false
			}
			i--
			flush()
		case '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				cur.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, false
			}
		case ';':
			flush()
			toks = append(toks, ";")
		case ' ', '\t', '\r', '\n':
			flush()
		case '=':
			// Join "key = value" into one token.
			if cur.Len() == 0 && len(toks) > 0 && toks[len(toks)-1] != ";" {
				cur.WriteString(toks[len(toks)-1])
				toks = toks[:len(toks)-1]
			}
			cur.WriteByte('=')
			for i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
				i++
			}
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks, true
}
