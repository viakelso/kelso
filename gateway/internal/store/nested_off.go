//go:build !race && !kelso_e2e

package store

// opening does nothing outside tests (nested_on.go).
func opening(func(int) string) (ended func()) { return func() {} }
