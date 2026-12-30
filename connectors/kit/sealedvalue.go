package kit

import (
	"encoding/base64"
	"encoding/binary"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/pkg/issued"
)

// Sealed values (09 Catalog conventions: sealed values). An op whose caller has to give back something the service
// said about an item, but which the caller isn't shown, returns it sealed: encrypted and authenticated, bound to the
// connection and to the item. Each sealing has a fresh nonce, so two sealed values say nothing of whether what they
// hold is equal. The kit owns the format; the key and the AEAD belong to the runtime.

// ValueSealer seals and opens values. A Ctx that runs ops with sealed values implements it. SealValue must be an AEAD
// with a random nonce.
type ValueSealer interface {
	SealValue(plaintext, aad []byte) ([]byte, error)
	// OpenValue returns ok false for a value that doesn't open: another aad, a changed value, or one whose key was
	// retired. Keys that can't be read are an error.
	OpenValue(sealed, aad []byte) (plaintext []byte, ok bool, err error)
}

// ErrNoValueSealer: an op with sealed values ran on a Ctx that can't seal.
var ErrNoValueSealer = &CallError{Code: problem.Internal, Reason: "the runtime can't seal values"}

// SealValue seals value for the caller, bound to ctx's connection and to item, the fields that name what the value is
// of (with what kind of value it is first). Screening leaves it as it is in this call's output (pkg/issued).
func SealValue(ctx Ctx, value string, item ...string) (string, error) {
	s, ok := ctx.(ValueSealer)
	if !ok {
		return "", ErrNoValueSealer
	}
	b, err := s.SealValue([]byte(value), sealedValueAAD(ctx, item))
	if err != nil {
		return "", err
	}
	out := issued.SealedPrefix + base64.RawURLEncoding.EncodeToString(b)
	if len(out) > issued.SealedMaxLen {
		return "", &CallError{Code: problem.Internal, Reason: "the value to seal is too long"}
	}
	issued.Mint(ctx, out)
	return out, nil
}

// OpenValue returns what SealValue sealed for the same connection and item. ok is false for any other string.
func OpenValue(ctx Ctx, sealed string, item ...string) (value string, ok bool, err error) {
	s, isSealer := ctx.(ValueSealer)
	if !isSealer {
		return "", false, ErrNoValueSealer
	}
	enc, isSealed := strings.CutPrefix(sealed, issued.SealedPrefix)
	if !isSealed || len(sealed) > issued.SealedMaxLen {
		return "", false, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", false, nil //nolint:nilerr // not a sealed value
	}
	plain, ok, err := s.OpenValue(b, sealedValueAAD(ctx, item))
	return string(plain), ok, err
}

// sealedValueAAD is the connection id and the item's fields, each prefixed with its uint32 big-endian length.
func sealedValueAAD(ctx Ctx, item []string) []byte {
	var b []byte
	for _, f := range append([]string{string(ctx.Connection().ID)}, item...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // bounded by MaxInputBytes
		b = append(b, f...)
	}
	return b
}
