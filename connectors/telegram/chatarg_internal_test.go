package telegram

import (
	"encoding/json"
	"testing"
)

// TestChatArgIntegerForms: every integer form within ±MaxID is a chat id (dCBOR decodes a positive one as uint64);
// zero, out of range and fractions are not.
func TestChatArgIntegerForms(t *testing.T) {
	for _, v := range []any{int64(5), int(5), int32(5), int16(5), int8(5), uint64(5), uint(5), uint32(5), uint16(5),
		uint8(5), float64(5), json.Number("5"), "5"} {
		if n, ok := chatArg(v); !ok || n != 5 {
			t.Errorf("%T %v: %d %v", v, v, n, ok)
		}
	}
	for _, v := range []any{uint64(MaxID), int64(-MaxID), int64(MaxID)} {
		if _, ok := chatArg(v); !ok {
			t.Errorf("%T %v refused", v, v)
		}
	}
	for _, v := range []any{uint64(0), uint64(MaxID + 1), uint64(1 << 63), int64(0), int64(-MaxID - 1), int8(0),
		float64(1.5), nil, true} {
		if n, ok := chatArg(v); ok {
			t.Errorf("%T %v accepted as %d", v, v, n)
		}
	}
}
