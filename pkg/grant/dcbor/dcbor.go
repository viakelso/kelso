// Package dcbor encodes and strictly decodes deterministic CBOR (RFC 8949 §4.2.1), the encoding of every signed
// kelso format: grants, keysets, trust bundles, receipts and approval statements (06 Grant format).
//
// Marshal uses core deterministic encoding: shortest integer and length forms, map keys sorted bytewise, no
// indefinite lengths, no tags, and nil maps and slices encoded as empty containers (never null), so Go and
// TypeScript produce the same bytes.
//
// Unmarshal is the decoder for untrusted input. It rejects duplicate map keys, unknown fields, indefinite lengths,
// tags, invalid UTF-8 and oversized containers, and then requires the input to be exactly the deterministic
// encoding of the decoded value. That last check makes every accepted encoding canonical (one value has one
// encoding, so a signature or hash covers exactly one meaning) and rejects missing required fields, which would
// re-encode as an explicit zero value.
package dcbor

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// MaxInput is the largest encoding Unmarshal accepts.
const MaxInput = 1 << 20

// ErrNotCanonical is returned when the input decodes but is not the deterministic encoding of its value.
var ErrNotCanonical = errors.New("dcbor: not the deterministic encoding")

// ErrTooLarge is returned for inputs larger than MaxInput.
var ErrTooLarge = errors.New("dcbor: input too large")

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
	// longMode is decMode for a container of many items (UnmarshalLong): arrays as long as the input allows.
	longMode cbor.DecMode
	// wfMode only checks well-formedness (Valid); it allows unknown fields because it decodes into nothing.
	wfMode cbor.DecMode
)

func init() {
	eo := cbor.CoreDetEncOptions()
	eo.NilContainers = cbor.NilContainerAsEmpty
	eo.TagsMd = cbor.TagsForbidden
	var err error
	if encMode, err = eo.EncMode(); err != nil {
		panic(err) //nolint:forbidigo // static options; fails only on a programming error at init
	}
	do := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   16,
		MaxArrayElements:  4096,
		MaxMapPairs:       4096,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		IntDec:            cbor.IntDecConvertSignedOrFail,
		NaN:               cbor.NaNDecodeForbidden,
		Inf:               cbor.InfDecodeForbidden,
	}
	if decMode, err = do.DecMode(); err != nil {
		panic(err) //nolint:forbidigo // static options; fails only on a programming error at init
	}
	long := do
	long.MaxArrayElements = maxArrayElements
	if longMode, err = long.DecMode(); err != nil {
		panic(err) //nolint:forbidigo // static options; fails only on a programming error at init
	}
	do.ExtraReturnErrors = cbor.ExtraDecErrorNone
	if wfMode, err = do.DecMode(); err != nil {
		panic(err) //nolint:forbidigo // static options; fails only on a programming error at init
	}
}

// Marshal returns the deterministic encoding of v.
func Marshal(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("dcbor: encode: %w", err)
	}
	return b, nil
}

// Unmarshal strictly decodes b into v (a pointer) and requires b to be the deterministic encoding of the result.
// Errors describe the structure, never the content of b.
func Unmarshal(b []byte, v any) error {
	if len(b) > MaxInput {
		return ErrTooLarge
	}
	rest, err := decMode.UnmarshalFirst(b, v)
	if err != nil {
		return fmt.Errorf("dcbor: decode: %w", sanitize(err))
	}
	if len(rest) != 0 {
		return errors.New("dcbor: trailing bytes")
	}
	again, err := encMode.Marshal(v)
	if err != nil {
		return fmt.Errorf("dcbor: re-encode: %w", err)
	}
	if !bytes.Equal(again, b) {
		return ErrNotCanonical
	}
	return nil
}

// maxArrayElements is the largest array length the CBOR library takes: an array of n items needs at least n bytes,
// so the input's own size bounds it.
const maxArrayElements = 2147483647

// UnmarshalLong is Unmarshal for a container of many items, such as a log export: the input may be up to maxInput
// bytes (the caller's bound for that format) and an array as long as the input holds; every other limit and the
// canonical-encoding check are Unmarshal's.
func UnmarshalLong(b []byte, v any, maxInput int) error {
	if len(b) > maxInput {
		return ErrTooLarge
	}
	rest, err := longMode.UnmarshalFirst(b, v)
	if err != nil {
		return fmt.Errorf("dcbor: decode: %w", sanitize(err))
	}
	if len(rest) != 0 {
		return errors.New("dcbor: trailing bytes")
	}
	again, err := encMode.Marshal(v)
	if err != nil {
		return fmt.Errorf("dcbor: re-encode: %w", err)
	}
	if !bytes.Equal(again, b) {
		return ErrNotCanonical
	}
	return nil
}

// Valid reports whether b is exactly one well-formed CBOR data item under the strict limits (no tags, no indefinite
// lengths, no duplicate keys, valid UTF-8). It does not require deterministic encoding.
func Valid(b []byte) error {
	if len(b) > MaxInput {
		return ErrTooLarge
	}
	var v any
	rest, err := wfMode.UnmarshalFirst(b, &v)
	if err != nil {
		return fmt.Errorf("dcbor: decode: %w", sanitize(err))
	}
	if len(rest) != 0 {
		return errors.New("dcbor: trailing bytes")
	}
	return nil
}

// sanitize keeps the library's error classes but drops messages that could quote input (field names come from our
// own types; values are never quoted by the library, but unknown-field errors quote the attacker's key).
func sanitize(err error) error {
	var unk *cbor.UnknownFieldError
	if errors.As(err, &unk) {
		return errors.New("unknown field")
	}
	var dup *cbor.DupMapKeyError
	if errors.As(err, &dup) {
		return errors.New("duplicate map key")
	}
	return err
}

// Tag returns the encoding of CBOR tag number n (at most 255) wrapping the already encoded data item content.
// Marshal forbids tags; the one place kelso uses a tag (COSE_Sign1, tag 18) builds it with this.
func Tag(n uint8, content []byte) []byte {
	const major = 6 << 5
	if n < 24 {
		return append([]byte{major | n}, content...)
	}
	return append([]byte{major | 24, n}, content...)
}
