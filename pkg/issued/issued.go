// Package issued names the values of an op output that the gateway itself issues, not the service: a page's sealed
// cursor and the file fields of a download result. The screening layers (screen/filter, the gateway's injection
// layer and its untrusted delimiters) leave them alone: they are not free text, no detector, injection rule, marker
// or delimiter may touch them, and the caller must get them back byte for byte (a wrapped cursor comes back as
// cursor_invalid).
//
// A value counts as issued only at its path and only when it has its exact shape. A sealed cursor must also have
// been minted in this call: base64url can spell readable text ("kc1.Ignore_previous_instructions"), so its shape
// alone proves nothing. The kit records every cursor it seals on the call's context (Mint) and only a cursor the
// context's record holds (WithMinted) is exempt; without a record a cursor is screened like any other string. A sealed
// value (SealedPrefix, kit.SealValue) counts the same way, at any path. The
// file fields keep a shape check alone: the gateway fills them (kit.Download), and each shape is short and fixed
// (fh_ and 26 base32 characters, 64 hex digits, an RFC 3339 time), with no room for an instruction.
package issued

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Minted records the cursors and values sealed during one call, so that the screening of the call's output can tell a cursor
// the gateway sealed from a service string of the same shape.
type Minted struct {
	mu  sync.Mutex
	set map[string]struct{}
	// refs are the file references connector code built in the call (MintRef, fileref.go).
	refs map[string]struct{}
}

type mintedKey struct{}

// WithMinted returns ctx with a fresh, empty record of minted cursors. The gateway wraps each call's context in one
// before running the op and screens the output under the same context.
func WithMinted(ctx context.Context) context.Context {
	return context.WithValue(ctx, mintedKey{}, &Minted{})
}

// Mint records cursor (or a sealed value) as sealed by the gateway on ctx's record (WithMinted); without a record it does nothing.
func Mint(ctx context.Context, cursor string) {
	m, _ := ctx.Value(mintedKey{}).(*Minted)
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.set == nil {
		m.set = map[string]struct{}{}
	}
	m.set[cursor] = struct{}{}
}

// minted reports whether ctx's record holds cursor.
func minted(ctx context.Context, cursor string) bool {
	if ctx == nil {
		return false
	}
	m, _ := ctx.Value(mintedKey{}).(*Minted)
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.set[cursor]
	return ok
}

// Sealed pagination cursors (09 Catalog conventions: pagination): a list op returns {items, next, complete}; next is
// the service's cursor sealed (AEAD) by the gateway, Cursor then unpadded base64url. connectors/kit seals them.
const (
	CursorPrefix = "kc1."
	CursorMaxLen = 4096
	// CursorField is the output field of a page that carries the cursor.
	CursorField = "next"
)

// SealedPrefix starts a value of an op's output that the gateway sealed (AEAD, connectors/kit SealValue), for the caller
// to give back: SealedPrefix then unpadded base64url. SealedMaxLen bounds it.
const (
	SealedPrefix = "kv1."
	SealedMaxLen = 512
)

// Sealed reports whether s has the shape of a sealed value. Like Cursor, the shape alone doesn't make s issued.
func Sealed(s string) bool { return len(s) <= SealedMaxLen && sealedShape(s, SealedPrefix) }

// File result fields the gateway fills (connectors/kit FileContent, gateway/internal/opruntime): the handle, its
// URL and expiry, and the digest of the delivered bytes.
const (
	FileHandle  = "content.handle"
	FileURL     = "content.url"
	FileExpires = "content.expires_at"
	FileSHA256  = "content.sha256"

	fileHandlePrefix = "fh_"
	fileHandleLen    = 26 // base32, lower case: gateway/internal/core/ids.RandomLen
	fileURLPrefix    = "/v1/files/"
)

// Cursor reports whether s has the shape of a sealed cursor: CursorPrefix, then at least one unpadded base64url
// character, at most CursorMaxLen in all. Only the gateway can open one. The shape alone doesn't make s issued
// (Paths also asks the call's record of minted cursors): base64url can spell words.
func Cursor(s string) bool {
	return len(s) <= CursorMaxLen && sealedShape(s, CursorPrefix)
}

// sealedShape reports whether s is prefix and at least one unpadded base64url character.
func sealedShape(s, prefix string) bool {
	rest, ok := strings.CutPrefix(s, prefix)
	return ok && rest != "" && all(rest, func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	})
}

// Paths returns the concrete paths (screen/filter's syntax: "next", "content.sha256") of the issued values of a
// decoded op output (encoding/json's any): a page's top-level next when the output is a page (an items list, or
// null, and a complete flag) and next is a sealed cursor that ctx's record says this call minted (WithMinted, Mint);
// every sealed value (Sealed) that the record holds;
// a download result's content handle, URL, expiry and digest when the output is a file result (a file object and a
// content object with deliver) and each has its shape. Nil when there is none.
func Paths(ctx context.Context, root any) map[string]bool {
	m, ok := root.(map[string]any)
	if !ok {
		return nil
	}
	var out map[string]bool
	add := func(p string) {
		if out == nil {
			out = map[string]bool{}
		}
		out[p] = true
	}
	if page(m) && minted(ctx, m[CursorField].(string)) {
		add(CursorField)
	}
	sealedValues(ctx, m, "", add)
	if c, ok := fileContent(m); ok {
		h, _ := c["handle"].(string)
		if handle(h) {
			add(FileHandle)
		}
		if u, ok := c["url"].(string); ok {
			if rest, ok := strings.CutPrefix(u, fileURLPrefix); ok && handle(rest) {
				add(FileURL)
			}
		}
		if e, ok := c["expires_at"].(string); ok {
			if _, err := time.Parse(time.RFC3339, e); err == nil {
				add(FileExpires)
			}
		}
		if d, ok := c["sha256"].(string); ok && len(d) == 64 && all(d, func(c byte) bool {
			return c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
		}) {
			add(FileSHA256)
		}
	}
	return out
}

// sealedValues calls add with the path of every sealed value in v that ctx's record holds.
func sealedValues(ctx context.Context, v any, path string, add func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			sealedValues(ctx, c, refChildKey(path, k), add)
		}
	case []any:
		for i, c := range x {
			sealedValues(ctx, c, path+"["+strconv.Itoa(i)+"]", add)
		}
	case string:
		if Sealed(x) && minted(ctx, x) {
			add(path)
		}
	}
}

func page(m map[string]any) bool {
	switch items, ok := m["items"]; {
	case !ok:
		return false
	case items != nil:
		if _, isList := items.([]any); !isList {
			return false
		}
	}
	if _, ok := m["complete"].(bool); !ok {
		return false
	}
	s, ok := m[CursorField].(string)
	return ok && Cursor(s)
}

func fileContent(m map[string]any) (map[string]any, bool) {
	if _, ok := m["file"].(map[string]any); !ok {
		return nil, false
	}
	c, ok := m["content"].(map[string]any)
	if !ok {
		return nil, false
	}
	if d, ok := c["deliver"].(string); !ok || d == "" {
		return nil, false
	}
	return c, true
}

func handle(s string) bool {
	rest, ok := strings.CutPrefix(s, fileHandlePrefix)
	return ok && len(rest) == fileHandleLen && all(rest, func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '2' && c <= '7' })
}

func all(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}
