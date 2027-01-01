package tokens

import "time"

// IssuedAfterRestore excludes even an earlier signature whose clock was ahead by the proof allowance.
// The epoch cutoff is an installation that has not declared a managed restore.
func IssuedAfterRestore(issued time.Time, cutoff time.Time) bool {
	return cutoff.Equal(time.Unix(0, 0)) || issued.After(cutoff.Add(proofFutureMax))
}

// AfterRestore checks freshness without making iat a required client-authentication claim. Without it, only an expiry
// beyond the longest assertion that could have been valid before the restore proves freshness; a short-lived new one may wait.
func (a *ClientAssertion) AfterRestore(cutoff time.Time) bool {
	if cutoff.Equal(time.Unix(0, 0)) {
		return true
	}
	if a.claims.Iat != nil {
		return IssuedAfterRestore(time.Unix(*a.claims.Iat, 0), cutoff)
	}
	return a.Expiry().After(cutoff.Add(MaxClientAssertionTTL + proofFutureMax))
}

// AfterRestore rejects user assertions from before the declared restore, including the clock allowance.
func (a *UserAssertion) AfterRestore(cutoff time.Time) bool {
	iat, _ := a.number("iat")
	return IssuedAfterRestore(time.Unix(iat, 0), cutoff)
}
