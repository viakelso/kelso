//go:build !linux

package main

// isTerminal is false where the worker doesn't run: it runs on Linux.
func isTerminal(uintptr) bool { return false }
