package brokerlocal

import (
	"bytes"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Broker-local objects are deterministic CBOR (RFC 8949 §4.2.1, core deterministic encoding). Nil maps and slices
// encode as empty containers, never null, so a record built in Go and one decoded from the wire hash the same.

type codec struct {
	enc cbor.EncMode
	dec cbor.DecMode
}

var codecs = sync.OnceValues(func() (codec, error) {
	eo := cbor.CoreDetEncOptions()
	eo.NilContainers = cbor.NilContainerAsEmpty
	em, err := eo.EncMode()
	if err != nil {
		return codec{}, err
	}
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   8,
		MaxArrayElements:  1024,
		MaxMapPairs:       1024,
		UTF8:              cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		return codec{}, err
	}
	return codec{enc: em, dec: dm}, nil
})

// Marshal encodes a broker-local object (ConnectionRecord, BrokerSettings, Ceiling, FenceEntry, ChangeLogEntry) as
// deterministic CBOR.
func Marshal(v any) ([]byte, error) {
	c, err := codecs()
	if err != nil {
		return nil, err
	}
	return c.enc.Marshal(v)
}

// decodeStrict decodes b into v and refuses anything but the one deterministic encoding of the result: oversize
// input, unknown or duplicate keys, indefinite lengths, tags, invalid UTF-8, trailing bytes, non-minimal integers,
// unsorted maps, and missing required fields (which re-encode differently).
func decodeStrict(b []byte, v any) error {
	return decodeStrictLimit(b, v, MaxObjectBytes)
}

func decodeStrictLimit(b []byte, v any, limit int) error {
	if len(b) > limit {
		return invalid("object", "larger than %d bytes", limit)
	}
	c, err := codecs()
	if err != nil {
		return err
	}
	if err := c.dec.Unmarshal(b, v); err != nil {
		return invalid("object", "not a well-formed object")
	}
	again, err := c.enc.Marshal(v)
	if err != nil || !bytes.Equal(again, b) {
		return invalid("object", "not in deterministic encoding, or a required field is missing")
	}
	return nil
}

// DecodeRecord decodes and validates a connection record from ChangeProposal.object or the broker's store.
func DecodeRecord(b []byte) (ConnectionRecord, error) {
	var r ConnectionRecord
	if err := decodeStrict(b, &r); err != nil {
		return ConnectionRecord{}, err
	}
	if err := ValidateRecord(r); err != nil {
		return ConnectionRecord{}, err
	}
	return r, nil
}

// DecodeSettings decodes and validates broker settings.
func DecodeSettings(b []byte) (BrokerSettings, error) {
	var s BrokerSettings
	if err := decodeStrict(b, &s); err != nil {
		return BrokerSettings{}, err
	}
	if err := ValidateSettings(s); err != nil {
		return BrokerSettings{}, err
	}
	return s, nil
}

// DecodeArgs decodes a source's canonical arguments (Source.Args: the dCBOR of a map with string keys) strictly, as
// the gateway's intake hands them to a watch kind (kit.RawPage.Args). Nested maps come back with string keys;
// integers as int64 or uint64, as CBOR has them.
func DecodeArgs(b []byte) (map[string]any, error) {
	if len(b) == 0 || len(b) > MaxSourceArgsBytes {
		return nil, invalid("args", "must be 1..%d bytes", MaxSourceArgsBytes)
	}
	var m map[string]any
	if err := decodeStrict(b, &m); err != nil {
		return nil, err
	}
	out, ok := stringKeys(m)
	if !ok {
		return nil, invalid("args", "not a map with string keys")
	}
	return out.(map[string]any), nil
}

// stringKeys converts the generic maps CBOR decodes to into maps with string keys; false if a key isn't a string.
func stringKeys(v any) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			y, ok := stringKeys(x)
			if !ok {
				return nil, false
			}
			out[k] = y
		}
		return out, true
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			s, ok := k.(string)
			y, ok2 := stringKeys(x)
			if !ok || !ok2 {
				return nil, false
			}
			out[s] = y
		}
		return out, true
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			y, ok := stringKeys(x)
			if !ok {
				return nil, false
			}
			out[i] = y
		}
		return out, true
	default:
		return v, true
	}
}
