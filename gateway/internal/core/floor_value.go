package core

import "crypto/sha256"

// FloorStepUpValue is what a floor step-up's passkey half signs (ADR-0027 §7): the request's bound value mixed with the
// challenge's own random id, so the value is new for every challenge. An assertion made for another challenge of the
// same request never counts, even from a passkey whose signature counter stays at 0. An approval's passkey half signs
// its statement's challenge, which offline verification checks, and is already one statement's. The confirmer checks
// it; the step-up hand-off offers it to the browser.
func FloorStepUpValue(id string, bound []byte) []byte {
	h := sha256.New()
	h.Write([]byte("kelso floor step-up v1\x00"))
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write(bound)
	return h.Sum(nil)
}
