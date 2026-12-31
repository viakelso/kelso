package brokerlocal

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrInvalidObject is wrapped by every validation and decoding refusal; the broker answers it with
// CodeInvalidObject.
var ErrInvalidObject = errors.New("brokerlocal: invalid object")

// Limits on object sizes. Larger objects are refused, never truncated.
const (
	MaxObjectBytes    = 64 << 10
	MaxOps            = 512
	MaxRootPrincipals = 256
	MaxFenceSlots     = 16
	MaxFenceEntries   = 64
	MaxConfigEntries  = 32
	MaxStringLen      = 512
)

// ObjectError names the field of a broker-local object that failed validation or decoding. It wraps
// ErrInvalidObject. Reasons never contain field values.
type ObjectError struct {
	Field  string // CBOR field path, e.g. "ceiling.ops" or "fence.default"
	Reason string
}

func (e *ObjectError) Error() string {
	return "brokerlocal: invalid object: " + e.Field + ": " + e.Reason
}

// Unwrap makes errors.Is(err, ErrInvalidObject) hold.
func (e *ObjectError) Unwrap() error { return ErrInvalidObject }

func invalid(field, format string, args ...any) error {
	return &ObjectError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

func accessRank(s string) int {
	switch s {
	case AccessRead:
		return 1
	case AccessReadWrite:
		return 2
	}
	return 0
}

func tierRank(s string) int {
	switch s {
	case TierDeny:
		return 1
	case TierRead:
		return 2
	case TierAllow:
		return 3
	}
	return 0
}

func statusRank(s string) int {
	switch s {
	case StatusDisabled:
		return 1
	case StatusActive:
		return 2
	}
	return 0
}

// validName is a slot or config key: lower-case letters, digits and "_", starting with a letter.
func validName(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// ValidConnectorID reports whether s is a connector id: lower-case letters, digits, "_" and "-", starting with a
// letter, at most 64 bytes ("github", "mcp-remote"). It is the first segment of every op id of the connector.
func ValidConnectorID(s string) bool {
	return validSegment(s)
}

// validID is a prefixed id such as "con_…" or "usr_…": the prefix, then 1..128 bytes of [A-Za-z0-9_-].
func validID(s, prefix string) bool {
	rest, ok := strings.CutPrefix(s, prefix)
	if !ok || rest == "" || len(rest) > 128 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validRoot is the id of who a chain can start at. An installed broker keeps this rule until it is updated, so it admits more
// than the gateway sends today, which is users only. It gives nobody access: ceiling.Check compares the root with the
// connection's owner and list.
func validRoot(s string) bool {
	return validID(s, "usr_") || validID(s, "agt_") || validID(s, "app_")
}

// plainText is a non-empty printable UTF-8 string without control characters, up to MaxStringLen bytes.
func plainText(s string) bool {
	if s == "" || len(s) > MaxStringLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// ValidateCeiling checks a ceiling: known access and tier levels, valid op patterns, and root principals that are
// absent or a non-empty list of distinct ids of users, agents or apps.
func ValidateCeiling(c Ceiling) error {
	return validateCeiling("ceiling", c)
}

func validateCeiling(field string, c Ceiling) error {
	if accessRank(c.Access) == 0 {
		return invalid(field+".access", "unknown level")
	}
	if len(c.Ops) > MaxOps {
		return invalid(field+".ops", "more than %d patterns", MaxOps)
	}
	for _, p := range c.Ops {
		if !ValidOpPattern(p) {
			return invalid(field+".ops", "invalid pattern")
		}
	}
	if tierRank(c.Raw) == 0 {
		return invalid(field+".raw", "unknown level")
	}
	if tierRank(c.MCP) == 0 {
		return invalid(field+".mcp", "unknown level")
	}
	if c.RootPrincipals != nil {
		if len(c.RootPrincipals) == 0 || len(c.RootPrincipals) > MaxRootPrincipals {
			return invalid(field+".root_principals", "must be absent or 1..%d ids", MaxRootPrincipals)
		}
		seen := make(map[string]bool, len(c.RootPrincipals))
		for _, r := range c.RootPrincipals {
			if !validRoot(r) || seen[r] {
				return invalid(field+".root_principals", "invalid or duplicate principal")
			}
			seen[r] = true
		}
	}
	return validateFiles(field, c)
}

// ValidConnectionID reports whether s has the form of a connection id.
func ValidConnectionID(s string) bool { return validID(s, "con_") }

// ValidSlot reports whether s has the form of a slot name.
func ValidSlot(s string) bool { return validName(s) }

// ValidateRecord checks a connection record's shape (06 Object formats): version, ids, the fence, slots, scope
// with its owner (a personal connection has a "usr_" owner, a shared one none), status and ceiling. It does not
// check the fence against a manifest; the broker derives the fence itself.
func ValidateRecord(r ConnectionRecord) error {
	if r.V != Version {
		return invalid("v", "unsupported version")
	}
	if !validID(r.ID, "con_") {
		return invalid("id", "not a connection id")
	}
	if !ValidConnectorID(r.Connector) {
		return invalid("connector", "not a connector id")
	}
	if r.Major < 1 {
		return invalid("major", "must be at least 1")
	}
	if len(r.Config) > MaxConfigEntries {
		return invalid("config", "more than %d entries", MaxConfigEntries)
	}
	for k, v := range r.Config {
		if !validName(k) || !plainText(v) {
			return invalid("config", "invalid key or value")
		}
	}
	if len(r.Fence) == 0 || len(r.Fence) > MaxFenceSlots {
		return invalid("fence", "must have 1..%d slots", MaxFenceSlots)
	}
	for slot, entries := range r.Fence {
		if !validName(slot) {
			return invalid("fence", "invalid slot name")
		}
		if len(entries) == 0 || len(entries) > MaxFenceEntries {
			return invalid("fence."+slot, "must have 1..%d entries", MaxFenceEntries)
		}
		for _, e := range entries {
			check := ValidateFenceEntry
			if IsMailScheme(e.Scheme) {
				check = ValidateMailFenceEntry // ADR-0060
			}
			if err := check(e); err != nil {
				return &ObjectError{Field: "fence." + slot, Reason: err.Error()}
			}
		}
	}
	if len(r.Slots) == 0 || len(r.Slots) > MaxFenceSlots {
		return invalid("slots", "must have 1..%d slots", MaxFenceSlots)
	}
	for i, s := range r.Slots {
		if !validName(s) || slices.Contains(r.Slots[:i], s) {
			return invalid("slots", "invalid or duplicate slot")
		}
	}
	for slot := range r.Fence {
		switch {
		case slot == SlotApp:
			return invalid("fence", "the app slot has no fence")
		case !slices.Contains(r.Slots, slot):
			return invalid("fence", "fence slot not listed in slots")
		}
	}
	switch r.Scope {
	case ScopeShared:
		if r.Owner != "" {
			return invalid("owner", "a shared connection has no owner")
		}
	case ScopePersonal:
		if !validID(r.Owner, "usr_") {
			return invalid("owner", "a personal connection needs a usr_ owner")
		}
	default:
		return invalid("scope", "unknown scope")
	}
	if r.Account != "" && !plainText(r.Account) {
		return invalid("account", "invalid account id")
	}
	if statusRank(r.Status) == 0 {
		return invalid("status", "unknown status")
	}
	return ValidateCeiling(r.Ceiling)
}

// ValidateSettings checks broker settings: version, the creation cap as a ceiling, and max_inflight ≥ 1.
func ValidateSettings(s BrokerSettings) error {
	if s.V != Version {
		return invalid("v", "unsupported version")
	}
	if s.MaxInflight < 1 {
		return invalid("max_inflight", "must be at least 1")
	}
	return validateCeiling("creation_cap", s.CreationCap)
}

// labelRe is the one connection label rule (api/openapi/kelso.v1.yaml ConnectionCreate.label): lower-case letters,
// digits and hyphens, at most 63, starting with a letter or digit. The gateway (create, adopt), the broker
// (`connection add`), the installer and the web admin check the same rule.
var labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidLabel reports whether s is a valid connection label.
func ValidLabel(s string) bool { return labelRe.MatchString(s) }
