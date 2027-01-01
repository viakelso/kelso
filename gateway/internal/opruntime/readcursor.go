package opruntime

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/issued"
)

// The cursor of a long read that needed an approval names it (39): four zero bytes, where other cursors have their key's
// version, which is never 0, then the id's length and the id. The seal covers it, so nobody can move it to another
// cursor. It is readable without the key, because the call is decided before op code opens the cursor.

// readHead is what the cursor of a read covered by approval id begins with; nil for none, or an id too long for its
// length byte, whose next page then asks for itself.
func readHead(id core.ApprovalID) []byte {
	n := len(id)
	if n == 0 || n > math.MaxUint8 {
		return nil
	}
	return append([]byte{0, 0, 0, 0, byte(n)}, id...)
}

// cutReadHead splits what readHead gives off a sealed cursor.
func cutReadHead(sealed []byte) (head, rest []byte) {
	if len(sealed) < 5 || string(sealed[:4]) != "\x00\x00\x00\x00" || len(sealed) < 5+int(sealed[4]) {
		return nil, sealed
	}
	n := 5 + int(sealed[4])
	return sealed[:n:n], sealed[n:]
}

// ReadApproval returns the approval that the cursor of a long read's input names, "" for none. It is a claim until the
// run opens the cursor, which it does before the first request.
func ReadApproval(input json.RawMessage) core.ApprovalID {
	var in struct {
		Cursor string `json:"cursor"`
	}
	if json.Unmarshal(input, &in) != nil || !issued.Cursor(in.Cursor) {
		return ""
	}
	sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(in.Cursor, issued.CursorPrefix))
	if err != nil {
		return ""
	}
	head, _ := cutReadHead(sealed)
	if len(head) == 0 || ids.Check(ids.PrefixApproval, string(head[5:])) != nil {
		return ""
	}
	return core.ApprovalID(head[5:])
}

// ReadEnd keeps a fixed history inside the end that its approver saw, even when execution starts later.
func (c *runCtx) ReadEnd() time.Time { return c.call.ReadUntil }
