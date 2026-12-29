// Package fakes has in-memory fakes of every port in core/ports.go, for tests that run without the real implementation
// of a port. Fakes are deterministic, safe for concurrent use, record their calls, and can be
// steered with the exported function fields. They are test code: never wire them into a binary.
package fakes
