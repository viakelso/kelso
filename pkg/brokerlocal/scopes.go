package brokerlocal

import "slices"

// The scopes a service granted a sign-in are nil while they aren't known (a pasted token, an answer that doesn't name
// them) and empty when the service said it granted none. Neither protobuf nor dCBOR keeps the two apart in a list, so a
// message and a stored row carry the second as a flag of its own.

// NoScopes is that flag for scopes.
func NoScopes(scopes []string) bool { return scopes != nil && len(scopes) == 0 }

// ScopesOf reads a list and its flag back.
func ScopesOf(list []string, none bool) []string {
	switch {
	case len(list) > 0:
		return slices.Clone(list)
	case none:
		return []string{}
	}
	return nil
}
