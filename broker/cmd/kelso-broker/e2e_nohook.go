//go:build !kelso_e2e

package main

// e2eOptions does nothing in default and release builds; the end-to-end hook is in e2e_hook.go (build tag
// kelso_e2e).
func e2eOptions(*env) error { return nil }
