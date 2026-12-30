package brokerlocal

import (
	"errors"
	"slices"
)

// ErrNoCommonRoot is returned by ClipCeiling when the proposal and the cap both restrict root principals and share
// none. No ceiling encodes "no root at all" (an absent list means any root), so the creation is refused.
var ErrNoCommonRoot = errors.New("brokerlocal: proposal and cap share no root principal")

// ClipCeiling returns the field-wise minimum of a proposed ceiling and the creation cap (06 Object formats,
// Clipping): the lower access and tier levels, the pairwise intersection of the op patterns (ClipOps), the
// intersection of root principals (absent means any), and the lower of each rate component. The result is
// narrower than or equal to both inputs. Both inputs must be valid ceilings.
func ClipCeiling(proposal, limit Ceiling) (Ceiling, error) {
	if err := ValidateCeiling(proposal); err != nil {
		return Ceiling{}, err
	}
	if err := validateCeiling("creation_cap", limit); err != nil {
		return Ceiling{}, err
	}
	out := Ceiling{
		Access: minByRank(proposal.Access, limit.Access, accessRank),
		Ops:    ClipOps(proposal.Ops, limit.Ops),
		Raw:    minByRank(proposal.Raw, limit.Raw, tierRank),
		MCP:    minByRank(proposal.MCP, limit.MCP, tierRank),
		Rate: Rate{
			RPS:         min(proposal.Rate.RPS, limit.Rate.RPS),
			Burst:       min(proposal.Rate.Burst, limit.Rate.Burst),
			Concurrency: min(proposal.Rate.Concurrency, limit.Rate.Concurrency),
		},
	}
	clipFiles(&out, proposal, limit)
	switch {
	case proposal.RootPrincipals == nil && limit.RootPrincipals == nil:
	case proposal.RootPrincipals == nil:
		out.RootPrincipals = slices.Clone(limit.RootPrincipals)
	case limit.RootPrincipals == nil:
		out.RootPrincipals = slices.Clone(proposal.RootPrincipals)
	default:
		for _, r := range proposal.RootPrincipals {
			if slices.Contains(limit.RootPrincipals, r) {
				out.RootPrincipals = append(out.RootPrincipals, r)
			}
		}
		if len(out.RootPrincipals) == 0 {
			return Ceiling{}, ErrNoCommonRoot
		}
	}
	return out, nil
}

func minByRank(a, b string, rank func(string) int) string {
	if rank(b) < rank(a) {
		return b
	}
	return a
}

// Clip returns a connection record created over the tunnel with its ceiling clipped to the broker's creation cap,
// and whether the stored ceiling differs from the proposed one in any way (outcome "clipped" rather than
// "applied"). That includes rewrites that allow the same: ops are sorted, and duplicate or redundant patterns are
// dropped (["github.*", "github.issue.get"] is stored as ["github.*"]), so "applied" means the stored ceiling is
// exactly the proposed one.
//
// A CREATE proposal must not carry Account, AccountActsAs or AllowSharedAccount (the broker sets them from the identity probe);
// Clip refuses one that does with an *ObjectError (invalid_object). Only the ceiling changes; the caller
// validates the rest of the record and derives its fence and slots.
func Clip(proposal ConnectionRecord, limit Ceiling) (ConnectionRecord, bool, error) {
	switch {
	case proposal.Account != "":
		return ConnectionRecord{}, false, invalid("account", "a CREATE must not set the account pin")
	case proposal.AccountActsAs != "":
		return ConnectionRecord{}, false, invalid("account_acts_as", "a CREATE must not set the account pin")
	case proposal.AllowSharedAccount != nil:
		return ConnectionRecord{}, false, invalid("allow_shared_account", "a CREATE must not set allow_shared_account")
	}
	c, err := ClipCeiling(proposal.Ceiling, limit)
	if err != nil {
		return ConnectionRecord{}, false, err
	}
	out := proposal
	out.Ceiling = c
	return out, !sameCeiling(c, proposal.Ceiling), nil
}

// sameCeiling reports whether two ceilings are identical field by field (an absent root list differs from any
// list).
func sameCeiling(a, b Ceiling) bool {
	return a.Access == b.Access && slices.Equal(a.Ops, b.Ops) && a.Raw == b.Raw && a.MCP == b.MCP &&
		(a.RootPrincipals == nil) == (b.RootPrincipals == nil) && slices.Equal(a.RootPrincipals, b.RootPrincipals) &&
		a.Rate == b.Rate && sameFiles(a, b)
}
