package manifest

import "slices"

// Action categories (30 Categories). Every op falls in one or more of four categories, derived from its
// definition, never from the requester; what agents may do is set per category (allow, ask or deny).
const (
	// CategoryRead: reads.
	CategoryRead = "read"
	// CategoryWrite: changes inside the service that reach no new person (label an issue, move a card).
	CategoryWrite = "write"
	// CategoryOutward: what other people receive or see (send mail, comment, publish, edit a published comment).
	CategoryOutward = "outward"
	// CategoryHighRisk: deleting, changes that can't be undone (payments included) and granting access. Shown as
	// "Risky actions".
	CategoryHighRisk = "high_risk"
)

// Categories lists the categories from the loosest to the strictest, the order every list of categories uses.
var Categories = []string{CategoryRead, CategoryWrite, CategoryOutward, CategoryHighRisk}

// highRiskEffects are the effects that put a write in CategoryHighRisk.
var highRiskEffects = []string{EffectDestructive, EffectIrreversible, EffectSecurity, EffectMoney, EffectCost}

// allWriteCategories is what a write whose effects are not known exactly falls in: every write category, so a new
// effect or a manifest mistake never lands in a looser one.
var allWriteCategories = []string{CategoryWrite, CategoryOutward, CategoryHighRisk}

// OpCategories derives an op's categories from its kind, risk and effects (30 Categories), in the order of
// Categories, never empty:
//
//   - a read is in read (one with effects or a risk above 1, which the lint refuses, also in the categories a
//     write with them would be in);
//   - a write of risk 3 or 4 with the outward effect, or of risk 3 without effects, is in outward (risk 3 is
//     "reaches other people"); a write with destructive, irreversible, security, money or cost, or of risk 4, is in
//     high_risk; any other write is in write, a write of risk 1 or 2 with only the outward effect included (a
//     reaction, closing an issue: visible, but rated low risk by its manifest, so it runs where writes run);
//   - a write with an effect this package doesn't know, and a kind that is neither read nor write (an unmatched raw
//     request, an unclassified call), is in write, outward and high_risk at once.
//
// An op in several categories gets the strictest of their permissions.
func OpCategories(kind string, risk int, effects []string) []string {
	switch kind {
	case KindRead:
		if risk == 1 && len(effects) == 0 {
			return []string{CategoryRead}
		}
		// A read with effects or a risk above 1 (refused by the lint, so a manifest mistake) is also in the
		// categories a write with them would be: a critical effect still asks where risky actions ask.
		return append([]string{CategoryRead}, OpCategories(KindWrite, risk, effects)...)
	case KindWrite:
	default:
		return slices.Clone(allWriteCategories)
	}
	var outward, high bool
	for _, e := range effects {
		switch {
		case e == EffectOutward:
			outward = true
		case slices.Contains(highRiskEffects, e):
			high = true
		default:
			return slices.Clone(allWriteCategories)
		}
	}
	if risk >= 4 || risk < 1 {
		high = true
	}
	if risk < 3 {
		outward = false // low-risk visible changes are writes (30 Categories: outward is risk 3)
	}
	if risk == 3 && !high {
		outward = true
	}
	var out []string
	if outward {
		out = append(out, CategoryOutward)
	}
	if high {
		out = append(out, CategoryHighRisk)
	}
	if out == nil {
		out = []string{CategoryWrite}
	}
	return out
}

// Categories returns the op's categories (OpCategories).
func (o *Op) Categories() []string { return OpCategories(o.Kind, o.Risk, o.Effects) }

// ValidCategory reports whether c names a category.
func ValidCategory(c string) bool { return slices.Contains(Categories, c) }
