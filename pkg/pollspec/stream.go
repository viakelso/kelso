package pollspec

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
)

// Stream messages (23 Near real time): a WebSocket or socket-mode stream yields everything its
// credential sees, so the broker passes a message on only when its targets, read at the stream spec's JSON pointers
// (manifest.Stream.Targets), match the canonical arguments of a source on the stream. This file reads those
// targets; it is shared by the broker's stream host and the tests that play it.

// MaxStreamMessage bounds one stream message the broker decodes: a page (watchwire.MaxPageBytes).
const MaxStreamMessage = 4 << 20

// MaxTargetBytes bounds a target value read from a message.
const MaxTargetBytes = 256

// DecodeMessage decodes one stream message (or one item of a long-poll answer) as a page is decoded: numbers as
// written, nesting bounded, nothing after the value. It refuses a message over MaxStreamMessage.
func DecodeMessage(b []byte) (any, error) {
	if len(b) > MaxStreamMessage {
		return nil, ErrTooLarge
	}
	return decodePage(b)
}

// StreamTarget returns the target value at ptr in a decoded message, as text: a string as it is, an integer
// (a JSON number without fraction or exponent) in its decimal form. ptr is a JSON pointer whose tokens may
// include one "*": the one member of an object (or element of an array) under which the rest of the pointer
// resolves ("/*/chat/id" over a bot update, whose one member besides update_id is the message, edited message,
// channel post or reaction). No member, or more than one, is no target; so are an empty value, a value over
// MaxTargetBytes, and anything but a string or an integer.
func StreamTarget(msg any, ptr string) (string, bool) {
	before, after, star := strings.Cut(ptr, "/*")
	if !star {
		x, ok := at(msg, ptr)
		if !ok {
			return "", false
		}
		return targetText(x)
	}
	if (after != "" && !strings.HasPrefix(after, "/")) || strings.Contains(after, "/*/") || strings.HasSuffix(after, "/*") {
		return "", false // one wildcard, and only as a whole token
	}
	parent, ok := at(msg, before)
	if !ok {
		return "", false
	}
	var found []any
	switch t := parent.(type) {
	case map[string]any:
		for _, v := range t {
			if x, ok := at(v, after); ok {
				found = append(found, x)
			}
		}
	case []any:
		for _, v := range t {
			if x, ok := at(v, after); ok {
				found = append(found, x)
			}
		}
	}
	if len(found) != 1 {
		return "", false
	}
	return targetText(found[0])
}

func targetText(x any) (string, bool) {
	var s string
	switch t := x.(type) {
	case string:
		s = t
	case json.Number:
		if _, ok := new(big.Int).SetString(t.String(), 10); !ok {
			return "", false
		}
		s = t.String()
	default:
		return "", false
	}
	if s == "" || len(s) > MaxTargetBytes {
		return "", false
	}
	return s, true
}

// StreamTargets reads every named target of a message; false when any of them is missing (the message has no
// target and is dropped).
func StreamTargets(msg any, targets map[string]string) (map[string]string, bool) {
	out := make(map[string]string, len(targets))
	for name, ptr := range targets {
		v, ok := StreamTarget(msg, ptr)
		if !ok {
			return nil, false
		}
		out[name] = v
	}
	return out, len(out) > 0
}

// TargetsMatch reports whether every target value equals the source's canonical argument of the same name: a
// string exactly, an integer argument (a chat id) by its decimal text. A target the arguments don't name, or an
// argument of another type, doesn't match: a message passes only for a source that watches exactly its target.
func TargetsMatch(vals map[string]string, args map[string]any) bool {
	if len(vals) == 0 {
		return false
	}
	for name, v := range vals {
		a, ok := argText(args[name])
		if !ok || a != v {
			return false
		}
	}
	return true
}

// argText is a canonical argument as target text.
func argText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case json.Number:
		if _, ok := new(big.Int).SetString(t.String(), 10); ok {
			return t.String(), true
		}
	case int:
		return strconv.FormatInt(int64(t), 10), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint64:
		return strconv.FormatUint(t, 10), true
	}
	return "", false
}
