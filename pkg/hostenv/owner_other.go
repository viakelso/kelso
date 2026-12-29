//go:build !unix

package hostenv

// BecomeOwner does nothing where there are no Unix owners.
func BecomeOwner(string) (string, error) { return "", nil }
