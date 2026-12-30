package brokerlocal

import (
	"errors"
	"maps"
	"slices"
)

// Field names returned by the narrowing checks name the first offending CBOR field, e.g. "ceiling.ops" or
// "creation_cap.rate.burst". An empty field means the change is narrowing.

// IsNarrowing reports whether next is narrower than or equal to prev in every field (06 Object formats). When it
// is not, field names the first offending field, in CDDL order. Fields the tunnel must not change (id, v,
// connector, major, slots, scope, owner, account, allow_shared_account) must be equal. next must be a valid record
// (ValidateRecord); an invalid next is never narrowing and is reported as the invalid field's top level name.
//
// IsNarrowing knows no manifest, so it refuses every config change ("config"). A config change may narrow only if
// the fence derived from the new config narrows; use IsNarrowingDerived (manifest.RecordNarrowing) for that.
func IsNarrowing(prev, next ConnectionRecord) (bool, string) {
	if !maps.Equal(prev.Config, next.Config) {
		if err := ValidateRecord(next); err != nil {
			return false, invalidField(err)
		}
		return false, "config"
	}
	return isNarrowing(prev, next)
}

// DeriveFence computes a connection's fence from its config (manifest.ResolveFence bound to the manifest).
type DeriveFence func(config map[string]string) (map[string][]FenceEntry, error)

// IsNarrowingDerived is IsNarrowing for proposals that may change config (06 Object formats: config "changes are
// allowed only if the resulting fence narrows"). When config changes, the fence derived from next.Config must
// narrow prev.Fence, and next.Fence must lie inside that derived fence; otherwise the change is reported as
// "config". The broker can therefore never store a config whose derivation is wider than what it enforced before,
// whatever fence the proposal carries.
func IsNarrowingDerived(prev, next ConnectionRecord, derive DeriveFence) (bool, string) {
	if maps.Equal(prev.Config, next.Config) {
		return isNarrowing(prev, next)
	}
	if err := ValidateRecord(next); err != nil {
		return false, invalidField(err)
	}
	if derive == nil {
		return false, "config"
	}
	derived, err := derive(next.Config)
	if err != nil || !fenceNarrowing(prev.Fence, derived) || !fenceNarrowing(derived, next.Fence) {
		return false, "config"
	}
	return isNarrowing(prev, next)
}

func isNarrowing(prev, next ConnectionRecord) (bool, string) {
	if err := ValidateRecord(next); err != nil {
		return false, invalidField(err)
	}
	switch {
	case next.V != prev.V:
		return false, "v"
	case next.ID != prev.ID:
		return false, "id"
	case next.Connector != prev.Connector:
		return false, "connector"
	case next.Major != prev.Major:
		return false, "major"
	case !fenceNarrowing(prev.Fence, next.Fence):
		return false, "fence"
	case !sameSet(prev.Slots, next.Slots):
		return false, "slots"
	case next.Scope != prev.Scope:
		return false, "scope"
	case next.Owner != prev.Owner:
		return false, "owner"
	case next.Account != prev.Account:
		return false, "account"
	case next.AccountActsAs != prev.AccountActsAs:
		return false, "account_acts_as"
	case !sameBoolPtr(prev.AllowSharedAccount, next.AllowSharedAccount):
		return false, "allow_shared_account"
	}
	if ok, f := ceilingNarrowing(prev.Ceiling, next.Ceiling); !ok {
		return false, "ceiling." + f
	}
	if statusRank(next.Status) > statusRank(prev.Status) {
		return false, "status"
	}
	return true, ""
}

// CeilingNarrowing reports whether next is narrower than or equal to prev field by field: access read ≤
// read_write; every op pattern of next covered by one of prev; raw and mcp deny ≤ read ≤ allow; root principals a
// subset (absent means any root, so adding the field narrows and removing it widens); each rate component ≤ prev.
// Both must be valid ceilings; an invalid next is never narrowing.
func CeilingNarrowing(prev, next Ceiling) (bool, string) {
	if err := ValidateCeiling(next); err != nil {
		return false, invalidField(err)
	}
	return ceilingNarrowing(prev, next)
}

func ceilingNarrowing(prev, next Ceiling) (bool, string) {
	switch {
	case accessRank(next.Access) == 0 || accessRank(next.Access) > accessRank(prev.Access):
		return false, "access"
	case !opsNarrowing(prev.Ops, next.Ops):
		return false, "ops"
	case tierRank(next.Raw) == 0 || tierRank(next.Raw) > tierRank(prev.Raw):
		return false, "raw"
	case tierRank(next.MCP) == 0 || tierRank(next.MCP) > tierRank(prev.MCP):
		return false, "mcp"
	case !rootsNarrowing(prev.RootPrincipals, next.RootPrincipals):
		return false, "root_principals"
	case next.Rate.RPS > prev.Rate.RPS:
		return false, "rate.rps"
	case next.Rate.Burst > prev.Rate.Burst:
		return false, "rate.burst"
	case next.Rate.Concurrency > prev.Rate.Concurrency:
		return false, "rate.concurrency"
	}
	return filesNarrowing(prev, next)
}

// SettingsNarrowing reports whether next broker settings are narrower than or equal to prev: the creation cap by
// the ceiling rules, max_inflight only downwards.
func SettingsNarrowing(prev, next BrokerSettings) (bool, string) {
	if err := ValidateSettings(next); err != nil {
		return false, invalidField(err)
	}
	if next.V != prev.V {
		return false, "v"
	}
	if ok, f := ceilingNarrowing(prev.CreationCap, next.CreationCap); !ok {
		return false, "creation_cap." + f
	}
	if next.MaxInflight > prev.MaxInflight {
		return false, "max_inflight"
	}
	return true, ""
}

func rootsNarrowing(prev, next []string) bool {
	if prev == nil {
		return true
	}
	if next == nil {
		return false
	}
	for _, r := range next {
		if !slices.Contains(prev, r) {
			return false
		}
	}
	return true
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func sameBoolPtr(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// invalidField returns the field of a validation error.
func invalidField(err error) string {
	var oe *ObjectError
	if errors.As(err, &oe) {
		return oe.Field
	}
	return "object"
}
