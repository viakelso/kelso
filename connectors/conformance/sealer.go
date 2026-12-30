package conformance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// TestSealer is the kit.CursorSealer of the conformance Ctx. It authenticates cursors with HMAC-SHA256 under a fixed
// key, so sealed cursors are deterministic and golden files stay stable. It does not encrypt: the service cursor is
// readable in the sealed form. It is for tests only; the gateway seals with pkg/aead under a per-workspace key.
type TestSealer struct{}

var testSealerKey = []byte("kelso-conformance-cursor-key-v1 (test only)")

func (TestSealer) mac(plain, aad []byte) []byte {
	m := hmac.New(sha256.New, testSealerKey)
	_, _ = m.Write(aad)
	_, _ = m.Write([]byte{0})
	_, _ = m.Write(plain)
	return m.Sum(nil)
}

// SealCursor returns plaintext ‖ HMAC(aad, plaintext).
func (s TestSealer) SealCursor(plain, aad []byte) ([]byte, error) {
	return append(append([]byte{}, plain...), s.mac(plain, aad)...), nil
}

// OpenCursor checks the tag in constant time.
func (s TestSealer) OpenCursor(sealed, aad []byte) ([]byte, error) {
	if len(sealed) < sha256.Size {
		return nil, errors.New("conformance: short cursor")
	}
	plain, tag := sealed[:len(sealed)-sha256.Size], sealed[len(sealed)-sha256.Size:]
	if !hmac.Equal(tag, s.mac(plain, aad)) {
		return nil, errors.New("conformance: cursor tag mismatch")
	}
	return plain, nil
}

// SealValue implements kit.ValueSealer as SealCursor does: deterministic, and the value is readable.
func (s TestSealer) SealValue(plain, aad []byte) ([]byte, error) {
	return s.SealCursor(plain, append([]byte("value\x00"), aad...))
}

// OpenValue implements kit.ValueSealer.
func (s TestSealer) OpenValue(sealed, aad []byte) ([]byte, bool, error) {
	plain, err := s.OpenCursor(sealed, append([]byte("value\x00"), aad...))
	return plain, err == nil, nil //nolint:nilerr // it doesn't open
}

// ContentTag implements kit.ContentTagger under the same fixed key.
func (s TestSealer) ContentTag(label string, content []byte) (string, error) {
	return hex.EncodeToString(s.mac(content, []byte("content tag\x00"+label))), nil
}

// CheckContentTag implements kit.ContentTagger.
func (s TestSealer) CheckContentTag(label string, content []byte, tag string) (bool, error) {
	want, err := s.ContentTag(label, content)
	return hmac.Equal([]byte(want), []byte(tag)), err
}
