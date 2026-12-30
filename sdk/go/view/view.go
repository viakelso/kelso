// Package view is the Kelso-View request header (docs/design/24-agent-interface.md, The view): the
// local choices of the CLI and `kelso mcp` (a folder's focus, account defaults, pins, the tool budget and the
// folder's note) that the gateway applies to a request.
//
// A view only narrows. It filters the catalog and the MCP tool list and picks defaults among the accounts the token
// can already use; it can't add a connection, an op, a scope or a level, so a forged view can do nothing the token
// couldn't. It is not authority and is never logged as such.
//
// Wire form: base64url without padding of the RFC 8785 (JCS) form of a JSON object, at most MaxHeader bytes.
// Decode accepts only the canonical form, so equal views have one encoding, which the gateway uses as the cache key
// and fingerprint of the tool list it builds for a view. Lists are sets: Encode sorts and deduplicates them.
//
// Absent and empty lists differ: an absent list (nil) leaves that dimension unrestricted, an empty one allows
// nothing. The JSON Schema is api/schemas/kelso-view.v1.json; the vectors are api/testvectors/kelso-view.json.
//
// Public contract (docs/design/36-contracts.md, How a contract may change).
package view

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/sdk/go/jcs"
)

// Header is the request header that carries a view.
const Header = "Kelso-View"

// Limits.
const (
	Version   = 1
	MaxHeader = 4096 // bytes of the header value
	MaxNote   = 500  // characters of the note
	MaxList   = 64   // entries of services, accounts, ops and defaults
	MaxPins   = 40   // the MCP server never serves more tools than this
	MinBudget = 500  // tokens; 0 means the gateway's default (5,000)
	MaxBudget = 200000
	maxGlob   = 160
	maxName   = 64
)

// Source says which local setting supplied a default (24 Choosing the account, rules 2 to 4). The gateway reports
// it as the call's account.chosen_by.
type Source string

// Sources of a default.
const (
	SourceEnv     Source = "env"     // KELSO_ACCOUNT_<SERVICE>
	SourceFolder  Source = "folder"  // the folder entry's accounts.<service>
	SourceProfile Source = "profile" // the profile's default for the service
)

// View is a decoded view.
type View struct {
	// Profile is the CLI profile's name, shown to agents (MCP instructions, kelso_session_info). Optional.
	Profile string
	// Services are connector ids. nil: every service.
	Services []string
	// Accounts are connection ids. nil: every connection the token can see.
	Accounts []string
	// Ops are op globs as in token constraints ('*' matches any run of characters, "**" is refused), matched
	// against "id" and "id@version". nil: every op.
	Ops []string
	// Defaults maps a connector id to the connection id that runs the service's ops when a call names none.
	Defaults map[string]string
	// DefaultsFrom says which setting supplied each default; a service absent here reads as SourceProfile.
	// Every key must be a key of Defaults. SourceProfile is implicit: Encode leaves it out and Decode refuses it.
	DefaultsFrom map[string]Source
	// Pin are op ids ("github.issue.get", optionally "@version") that MCP keeps as direct tools in discovery mode.
	Pin []string
	// Budget is the MCP tool list's size in estimated tokens. 0: the gateway's default.
	Budget int
	// Note is the folder entry's note, the user's own text shown to agents. The gateway cleans it as connector
	// text before it reaches an agent.
	Note string
}

// Error is a malformed view. It never quotes the view.
type Error struct{ Reason string }

func (e *Error) Error() string { return "kelso-view: " + e.Reason }

func fail(format string, a ...any) error { return &Error{Reason: fmt.Sprintf(format, a...)} }

// Encode returns the header value of v: base64url without padding of its JCS form. It validates v first.
func (v View) Encode() (string, error) {
	b, err := v.Canonical()
	if err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(b)
	if len(s) > MaxHeader {
		return "", fail("larger than %d bytes", MaxHeader)
	}
	return s, nil
}

// Canonical returns the JCS form of v, the JSON the header carries. Lists are sorted and deduplicated.
func (v View) Canonical() ([]byte, error) {
	v = v.normalized()
	if err := v.Validate(); err != nil {
		return nil, err
	}
	m := map[string]any{"v": Version}
	if v.Profile != "" {
		m["profile"] = v.Profile
	}
	for k, l := range map[string][]string{"services": v.Services, "accounts": v.Accounts, "ops": v.Ops} {
		if l != nil {
			m[k] = anyList(l)
		}
	}
	if len(v.Pin) > 0 {
		m["pin"] = anyList(v.Pin)
	}
	if len(v.Defaults) > 0 {
		d := map[string]any{}
		for k, x := range v.Defaults {
			d[k] = x
		}
		m["defaults"] = d
	}
	if len(v.DefaultsFrom) > 0 {
		d := map[string]any{}
		for k, x := range v.DefaultsFrom {
			d[k] = string(x)
		}
		m["defaults_from"] = d
	}
	if v.Budget != 0 {
		m["budget"] = v.Budget
	}
	if v.Note != "" {
		m["note"] = v.Note
	}
	return jcs.Canonical(m)
}

func anyList(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// normalized sorts and deduplicates the lists, keeping nil and empty apart, and drops empty maps.
func (v View) normalized() View {
	norm := func(l []string) []string {
		if l == nil {
			return nil
		}
		out := slices.Clone(l)
		slices.Sort(out)
		return slices.Compact(out)
	}
	v.Services, v.Accounts, v.Ops, v.Pin = norm(v.Services), norm(v.Accounts), norm(v.Ops), norm(v.Pin)
	if len(v.Pin) == 0 {
		v.Pin = nil
	}
	if len(v.Defaults) == 0 {
		v.Defaults = nil
	}
	if v.DefaultsFrom != nil {
		// SourceProfile is the implicit source: dropping it keeps one encoding per view.
		from := maps.Clone(v.DefaultsFrom)
		maps.DeleteFunc(from, func(_ string, src Source) bool { return src == SourceProfile })
		v.DefaultsFrom = from
	}
	if len(v.DefaultsFrom) == 0 {
		v.DefaultsFrom = nil
	}
	return v
}

// Decode parses a header value. It refuses anything but the canonical encoding of a valid view: a value over
// MaxHeader bytes, padding or other base64 alphabets, JSON that is not in JCS form (which also refuses duplicate
// members), unknown members, nulls, a version other than 1, a defaults_from entry of profile (the implicit source),
// and every limit of Validate.
func Decode(header string) (View, error) {
	if len(header) > MaxHeader {
		return View{}, fail("larger than %d bytes", MaxHeader)
	}
	if header == "" {
		return View{}, fail("empty")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(header)
	if err != nil {
		return View{}, fail("not base64url without padding")
	}
	canon, err := jcs.Transform(b)
	if err != nil || !bytes.Equal(canon, b) {
		return View{}, fail("not RFC 8785 JSON")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return View{}, fail("not a JSON object")
	}
	var v View
	seenV := false
	for k, r := range raw {
		if string(r) == "null" {
			return View{}, fail("%s is null", k)
		}
		var err error
		switch k {
		case "v":
			var n int
			if err = json.Unmarshal(r, &n); err == nil && n != Version {
				return View{}, fail("version %d is not supported", n)
			}
			seenV = true
		case "profile":
			err = json.Unmarshal(r, &v.Profile)
		case "services":
			err = json.Unmarshal(r, &v.Services)
		case "accounts":
			err = json.Unmarshal(r, &v.Accounts)
		case "ops":
			err = json.Unmarshal(r, &v.Ops)
		case "pin":
			err = json.Unmarshal(r, &v.Pin)
		case "defaults":
			err = json.Unmarshal(r, &v.Defaults)
		case "defaults_from":
			err = json.Unmarshal(r, &v.DefaultsFrom)
		case "budget":
			err = json.Unmarshal(r, &v.Budget)
		case "note":
			err = json.Unmarshal(r, &v.Note)
		default:
			return View{}, fail("unknown member %s", strconv.Quote(k))
		}
		if err != nil {
			return View{}, fail("%s has the wrong type", k)
		}
	}
	if !seenV {
		return View{}, fail("v is missing")
	}
	for _, l := range [][]string{v.Services, v.Accounts, v.Ops, v.Pin} {
		if !slices.IsSorted(l) || len(slices.Compact(slices.Clone(l))) != len(l) {
			return View{}, fail("lists must be sorted and without duplicates")
		}
	}
	if v.Pin != nil && len(v.Pin) == 0 {
		return View{}, fail("pin is empty")
	}
	if v.Defaults != nil && len(v.Defaults) == 0 || v.DefaultsFrom != nil && len(v.DefaultsFrom) == 0 {
		return View{}, fail("defaults is empty")
	}
	for _, src := range v.DefaultsFrom {
		if src == SourceProfile {
			return View{}, fail("defaults_from names profile, which is implicit")
		}
	}
	if _, ok := raw["budget"]; ok && v.Budget == 0 {
		return View{}, fail("budget is 0")
	}
	if _, ok := raw["profile"]; ok && v.Profile == "" {
		return View{}, fail("profile is empty")
	}
	if _, ok := raw["note"]; ok && v.Note == "" {
		return View{}, fail("note is empty")
	}
	if err := v.Validate(); err != nil {
		return View{}, err
	}
	return v, nil
}

// Validate checks every member's form and limit.
func (v View) Validate() error {
	if v.Profile != "" && !ValidProfileName(v.Profile) {
		return fail("profile name")
	}
	if err := checkList("services", v.Services, MaxList, validConnector); err != nil {
		return err
	}
	if err := checkList("accounts", v.Accounts, MaxList, validConnectionID); err != nil {
		return err
	}
	if err := checkList("ops", v.Ops, MaxList, ValidOpGlob); err != nil {
		return err
	}
	if err := checkList("pin", v.Pin, MaxPins, validOpRef); err != nil {
		return err
	}
	if len(v.Defaults) > MaxList {
		return fail("defaults has more than %d entries", MaxList)
	}
	for s, id := range v.Defaults {
		if !validConnector(s) || !validConnectionID(id) {
			return fail("defaults entry")
		}
	}
	for s, src := range v.DefaultsFrom {
		if _, ok := v.Defaults[s]; !ok {
			return fail("defaults_from names a service without a default")
		}
		if src != SourceEnv && src != SourceFolder && src != SourceProfile {
			return fail("defaults_from source")
		}
	}
	if v.Budget != 0 && (v.Budget < MinBudget || v.Budget > MaxBudget) {
		return fail("budget outside %d..%d", MinBudget, MaxBudget)
	}
	if !utf8.ValidString(v.Note) || utf8.RuneCountInString(v.Note) > MaxNote {
		return fail("note longer than %d characters or not UTF-8", MaxNote)
	}
	return nil
}

func checkList(name string, l []string, limit int, ok func(string) bool) error {
	if len(l) > limit {
		return fail("%s has more than %d entries", name, limit)
	}
	for _, s := range l {
		if !ok(s) {
			return fail("%s entry", name)
		}
	}
	return nil
}

// ValidProfileName reports whether s is a profile name: 1 to 64 of [a-z0-9_-], starting with a letter or digit.
// The same grammar names profiles in config.toml and profile directories.
func ValidProfileName(s string) bool {
	if s == "" || len(s) > maxName || !isLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !isLowerAlnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isLowerAlnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// validConnector is a connector id: a letter, then up to 63 of [a-z0-9_-] (pkg/brokerlocal).
func validConnector(s string) bool {
	if s == "" || len(s) > maxName || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !isLowerAlnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validConnectionID is "con_" and 1 to 128 of [A-Za-z0-9_-].
func validConnectionID(s string) bool {
	rest, ok := strings.CutPrefix(s, "con_")
	if !ok || rest == "" || len(rest) > 128 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !isLowerAlnum(c) && (c < 'A' || c > 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ValidOpGlob reports whether s is an op glob as token constraints take it: op id characters, '@' before a
// version and '*', no "**".
func ValidOpGlob(s string) bool {
	if s == "" || len(s) > maxGlob || strings.Contains(s, "**") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isLowerAlnum(c) && c != '.' && c != '_' && c != '-' && c != '@' && c != '*' {
			return false
		}
	}
	return true
}

// validOpRef is an op id ("github.issue.get") with an optional "@version".
func validOpRef(s string) bool {
	id, ver, hasVer := strings.Cut(s, "@")
	if hasVer {
		if n, err := strconv.Atoi(ver); err != nil || n < 1 || strconv.Itoa(n) != ver {
			return false
		}
	}
	segs := strings.Split(id, ".")
	if len(segs) < 2 || len(s) > maxGlob {
		return false
	}
	for _, seg := range segs {
		if seg == "" || seg[0] < 'a' || seg[0] > 'z' {
			return false
		}
		for i := 1; i < len(seg); i++ {
			if c := seg[i]; !isLowerAlnum(c) && c != '_' {
				return false
			}
		}
	}
	return true
}

// AllowsService reports whether the view keeps a connector.
func (v View) AllowsService(service string) bool {
	return v.Services == nil || slices.Contains(v.Services, service)
}

// AllowsAccount reports whether the view keeps a connection, by id.
func (v View) AllowsAccount(id string) bool {
	return v.Accounts == nil || slices.Contains(v.Accounts, id)
}

// AllowsOp reports whether the view keeps an op: its service is kept and a glob matches "id" or "id@version".
func (v View) AllowsOp(id string, version int) bool {
	service, _, _ := strings.Cut(id, ".")
	if !v.AllowsService(service) {
		return false
	}
	if v.Ops == nil {
		return true
	}
	withVersion := id + "@" + strconv.Itoa(version)
	return slices.ContainsFunc(v.Ops, func(g string) bool { return GlobMatch(g, id) || GlobMatch(g, withVersion) })
}

// Default returns the default connection for a service and the setting that supplied it.
func (v View) Default(service string) (id string, from Source, ok bool) {
	id, ok = v.Defaults[service]
	if !ok {
		return "", "", false
	}
	from, set := v.DefaultsFrom[service]
	if !set {
		from = SourceProfile
	}
	return id, from, true
}

// Narrow returns v narrowed by w, the nearer layer (a profile's view narrowed by a folder entry's, then by `kelso
// mcp --services`):
//
//   - services, accounts and ops keep only what both allow (nil allows everything). Ops intersect as token
//     constraints do: a glob of either side is kept when the other side covers it, which is sound (every kept glob
//     is inside both) and may drop an overlap neither side covers alone ("github.*" and "*.get" give nothing);
//   - w's defaults replace v's for the same service, with their sources;
//   - pins are the union;
//   - w's profile, budget and note replace v's when w sets them.
//
// A default or pin outside the narrowed sets is kept: the gateway refuses such a default (account_unknown or
// outside_focus) instead of falling back, and ignores such a pin.
func (v View) Narrow(w View) View {
	out := View{Profile: v.Profile, Budget: v.Budget, Note: v.Note}
	if w.Profile != "" {
		out.Profile = w.Profile
	}
	if w.Budget != 0 {
		out.Budget = w.Budget
	}
	if w.Note != "" {
		out.Note = w.Note
	}
	exact := func(x string, l []string) bool { return slices.Contains(l, x) }
	out.Services = intersect(v.Services, w.Services, exact)
	out.Accounts = intersect(v.Accounts, w.Accounts, exact)
	out.Ops = intersect(v.Ops, w.Ops, func(g string, l []string) bool {
		return slices.ContainsFunc(l, func(p string) bool { return GlobCovers(p, g) })
	})
	if len(v.Defaults)+len(w.Defaults) > 0 {
		out.Defaults = maps.Clone(v.Defaults)
		if out.Defaults == nil {
			out.Defaults = map[string]string{}
		}
		out.DefaultsFrom = map[string]Source{}
		for s := range v.Defaults {
			_, from, _ := v.Default(s)
			out.DefaultsFrom[s] = from
		}
		for s := range w.Defaults {
			id, from, _ := w.Default(s)
			out.Defaults[s], out.DefaultsFrom[s] = id, from
		}
	}
	if len(v.Pin)+len(w.Pin) > 0 {
		out.Pin = append(slices.Clone(v.Pin), w.Pin...)
	}
	return out.normalized()
}

// intersect keeps the members of a ∪ b that the other list covers; nil is unrestricted, and an empty result is an
// empty, non-nil list (nothing allowed).
func intersect(a, b []string, covered func(string, []string) bool) []string {
	switch {
	case a == nil:
		return slices.Clone(b)
	case b == nil:
		return slices.Clone(a)
	}
	out := []string{}
	for _, x := range a {
		if covered(x, b) {
			out = append(out, x)
		}
	}
	for _, x := range b {
		if covered(x, a) {
			out = append(out, x)
		}
	}
	return out
}

// GlobCovers reports whether every string glob g matches is matched by glob p ('*' matches any run of characters).
// It treats each '*' of g as a symbol only a '*' of p can consume, which is sound and may refuse some containments
// that hold (the rule of token constraints, gateway/internal/tokens).
func GlobCovers(p, g string) bool {
	prev := make([]bool, len(g)+1)
	cur := make([]bool, len(g)+1)
	prev[0] = true
	for i := 1; i <= len(p); i++ {
		pc := p[i-1]
		cur[0] = prev[0] && pc == '*'
		for j := 1; j <= len(g); j++ {
			if pc == '*' {
				cur[j] = prev[j] || cur[j-1]
			} else {
				cur[j] = prev[j-1] && g[j-1] == pc
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(g)]
}

// GlobMatch reports whether glob p matches s, which has no '*'.
func GlobMatch(p, s string) bool {
	if strings.IndexByte(s, '*') >= 0 {
		return false
	}
	return GlobCovers(p, s)
}

// ErrNoView is returned by FromHeader when the request carries no view.
var ErrNoView = errors.New("kelso-view: none")

// FromHeader decodes the view of a request's header values: none is ErrNoView, more than one is refused.
func FromHeader(values []string) (View, error) {
	switch len(values) {
	case 0:
		return View{}, ErrNoView
	case 1:
		return Decode(values[0])
	}
	return View{}, fail("more than one header")
}
