package kit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/issued"
)

// Sealed pagination cursors (09 Catalog conventions: pagination). A list op takes {limit, cursor} and returns
// {items, next, complete}. Op code sees only the service's own cursor; the caller sees only a sealed one: the
// service cursor encrypted and authenticated with the op, its version, the connection and a hash of the other
// arguments as associated data. Replaying a cursor on another op, connection or with other arguments fails with
// cursor_invalid. The service's API and its MCP server count their pages apart, so a cursor also says which of them gave it
// (ByTool), and the other way refuses it (ErrCursorOtherWay).
//
// The kit owns the format; the key and the AEAD belong to the runtime, which implements CursorSealer on its Ctx
// (the gateway with pkg/aead under a per-workspace key: the associated data names no workspace, so the key must). A
// cursor names no principal and has no expiry (09): another caller on the same connection with the same arguments
// may use it.

// CursorSealer seals and opens cursors. A Ctx that runs paginated ops implements it. Seal must be an AEAD:
// Open fails unless sealed came from Seal with the same aad.
type CursorSealer interface {
	SealCursor(plaintext, aad []byte) ([]byte, error)
	OpenCursor(sealed, aad []byte) ([]byte, error)
}

// Cursor size caps.
const (
	MaxCursorLen        = issued.CursorMaxLen // a sealed cursor as the caller passes it
	MaxServiceCursorLen = 2048                // the service's own cursor
)

const (
	cursorPrefix = issued.CursorPrefix // the screening layers recognise the shape by issued.Cursor, provenance by issued.Mint
	cursorAADTag = "kelso-cursor-v1"
)

// The first byte of a cursor's plaintext: the way its page came by.
const (
	cursorByAPI  = 1
	cursorByTool = 2
)

func cursorWay(byTool bool) byte {
	if byTool {
		return cursorByTool
	}
	return cursorByAPI
}

// cursorAAD binds a cursor: "kelso-cursor-v1" ‖ op id ‖ version ‖ connection id ‖ args hash, each field prefixed with
// its uint32 big-endian length.
func cursorAAD(opID string, version int, connection string, argsHash [32]byte) []byte {
	var b []byte
	b = append(b, cursorAADTag...)
	for _, f := range [][]byte{[]byte(opID), []byte(strconv.Itoa(version)), []byte(connection), argsHash[:]} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // lengths are bounded by MaxInputBytes
		b = append(b, f...)
	}
	return b
}

// argsHash is SHA-256 of the canonical JSON (keys sorted) of the input without cursor and limit: a caller may change
// the page size between pages, nothing else.
func argsHash(in map[string]any) ([32]byte, error) {
	rest := make(map[string]any, len(in))
	for k, v := range in {
		if k != "cursor" && k != "limit" {
			rest[k] = v
		}
	}
	b, err := json.Marshal(rest)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// sealCursor turns a service cursor, of a page that came by the tool or by the API, into the caller's cursor.
func sealCursor(s CursorSealer, service string, byTool bool, aad []byte) (string, error) {
	if len(service) > MaxServiceCursorLen {
		return "", &CallError{Code: ErrNoCursorSealer.Code, Reason: "service cursor is too long"}
	}
	plain := append([]byte{cursorWay(byTool)}, service...)
	sealed, err := s.SealCursor(plain, aad)
	if err != nil {
		return "", &CallError{Code: ErrNoCursorSealer.Code, Reason: "sealing the cursor failed"}
	}
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// openCursor turns the caller's cursor back into the service cursor, for a call that goes by the tool or by the API. A cursor
// of the other way is ErrCursorOtherWay, every other failure ErrCursorInvalid.
func openCursor(s CursorSealer, cursor string, byTool bool, aad []byte) (string, error) {
	if len(cursor) > MaxCursorLen {
		return "", ErrCursorInvalid
	}
	enc, ok := strings.CutPrefix(cursor, cursorPrefix)
	if !ok {
		return "", ErrCursorInvalid
	}
	sealed, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", ErrCursorInvalid
	}
	plain, err := s.OpenCursor(sealed, aad)
	if err != nil || len(plain) < 1 {
		return "", ErrCursorInvalid
	}
	switch plain[0] {
	case cursorWay(byTool):
		return string(plain[1:]), nil
	case cursorWay(!byTool):
		return "", ErrCursorOtherWay
	}
	return "", ErrCursorInvalid
}

// Limit clamps a requested page size: def when unset or not positive, at most maxLimit.
func Limit(requested, def, maxLimit int) int {
	if requested <= 0 {
		requested = def
	}
	return max(1, min(requested, maxLimit))
}
