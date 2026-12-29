package webauthn

import (
	"crypto/rand"
	"crypto/subtle"
)

// randRead fills b from crypto/rand, which never fails on supported platforms (Go 1.24+ crashes the program
// rather than return an error).
func randRead(b []byte) { _, _ = rand.Read(b) }

func constantTimeEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
