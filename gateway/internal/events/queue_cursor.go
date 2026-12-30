package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// Subscription cursors (23 Pull and long-poll): "cur_" + base64url(subscription id ‖ position ‖ epoch ‖ tag), where
// epoch is the stream epoch of the SSE stream that delivered the event (0 for a pull) and tag is the first
// CursorTagSize bytes of HMAC-SHA-256(k_sub, "kelso-cursor-v2" ‖ subscription id ‖ position ‖ epoch). A cursor a
// stream handed out can't ack once a newer stream replaced that stream, whichever way the ack arrives. k_sub is
// derived once per subscription from the workspace's event-cursor key through the key backend:
// k_sub = MAC(event-cursor key, "kelso-event-cursor-v1", frame(workspace, subscription)). The backend's key never
// leaves it; k_sub is held only for one request. A cursor checks under the active key version and, after a
// rotation, under the retiring ones inside their overlap (keys rotate-mac --purpose event-cursor, ADR-0053).

// CursorTagSize is the cursor MAC's length in bytes (128 bits).
const CursorTagSize = 16

// maxCursorLen bounds the text of a cursor before decoding (an id of 30 characters, 16 bytes and a tag, in base64).
const maxCursorLen = 128

const (
	cursorKeyLabel = "kelso-event-cursor-v1"
	cursorTagLabel = "kelso-cursor-v2"
)

// cursorKeys holds the derived cursor keys of one subscription for one request: the active version's first.
type cursorKeys struct {
	sub  core.SubscriptionID
	keys [][]byte
}

// cursorKeysFor derives the subscription's cursor keys under every usable event-cursor key version, active first.
func (s *Queue) cursorKeysFor(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, sub core.SubscriptionID) (*cursorKeys, error) {
	rows, err := q.ListWorkspaceKeys(ctx, string(wsp), string(keywrap.PurposeEventCursor))
	if err != nil {
		return nil, queueInternal("event-cursor keys", err)
	}
	ck := &cursorKeys{sub: sub}
	data := aead.Frame(string(wsp), string(sub))
	add := func(r store.WorkspaceKey) error {
		ref, err := keys.ParseRef(r.KeyRef)
		if err != nil || ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != keywrap.PurposeEventCursor {
			return queueInternal("event-cursor key", keys.ErrForeignRef)
		}
		k, err := s.cfg.Wrapper.MAC(store.Join(ctx, q), ref, cursorKeyLabel, data)
		if err != nil {
			return queueInternal("derive cursor key", err)
		}
		ck.keys = append(ck.keys, k)
		return nil
	}
	now := s.now()
	for _, st := range []keys.Status{keys.StatusActive, keys.StatusRetiring} {
		for i := len(rows) - 1; i >= 0; i-- { // newest first
			if st == keys.StatusRetiring && rows[i].RetireAfter != nil && !now.Before(*rows[i].RetireAfter) {
				continue // past its overlap (keys rotate-mac): the sweep disables it, cursors stop at once
			}
			if keys.Status(rows[i].Status) == st {
				if err := add(rows[i]); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(ck.keys) == 0 {
		return nil, queueInternal("event-cursor key", keys.ErrNotProvisioned)
	}
	return ck, nil
}

// clear zeroes the derived keys.
func (c *cursorKeys) clear() {
	for _, k := range c.keys {
		clear(k)
	}
}

func cursorTag(key []byte, sub core.SubscriptionID, pos, epoch uint64) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(cursorTagLabel))
	m.Write([]byte(sub))
	m.Write(binary.BigEndian.AppendUint64(nil, pos))
	m.Write(binary.BigEndian.AppendUint64(nil, epoch))
	return m.Sum(nil)[:CursorTagSize]
}

// format returns the cursor of position pos handed out by the stream of epoch (0: a pull), under the active key.
func (c *cursorKeys) format(pos uint64, epoch int64) string {
	return formatCursor(c.keys[0], c.sub, pos, uint64(epoch)) //nolint:gosec // epochs are non-negative (CHECK)
}

func formatCursor(key []byte, sub core.SubscriptionID, pos, epoch uint64) string {
	b := make([]byte, 0, len(sub)+16+CursorTagSize)
	b = append(b, sub...)
	b = binary.BigEndian.AppendUint64(b, pos)
	b = binary.BigEndian.AppendUint64(b, epoch)
	b = append(b, cursorTag(key, sub, pos, epoch)...)
	return string(ids.PrefixCursor) + base64.RawURLEncoding.EncodeToString(b)
}

// parse returns the position a cursor names and the epoch of the stream that handed it out (0: a pull), or
// cursor_invalid for a cursor of another subscription, a changed or malformed one. Positions start at 1, so 0 is
// never valid.
func (c *cursorKeys) parse(cur string) (pos uint64, epoch int64, err error) {
	sub, pos, ep, tag, ok := splitCursor(cur)
	if !ok || sub != string(c.sub) || pos == 0 || ep > 1<<62 {
		return 0, 0, kelso.New(problem.CursorInvalid, "")
	}
	for _, k := range c.keys {
		if hmac.Equal(tag, cursorTag(k, c.sub, pos, ep)) {
			return pos, int64(ep), nil
		}
	}
	return 0, 0, kelso.New(problem.CursorInvalid, "")
}

func notBase64URL(r rune) bool {
	return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

// splitCursor decodes a cursor's parts without checking its tag. It never panics on any input.
func splitCursor(cur string) (sub string, pos, epoch uint64, tag []byte, ok bool) {
	if len(cur) > maxCursorLen {
		return "", 0, 0, nil, false
	}
	raw, found := strings.CutPrefix(cur, string(ids.PrefixCursor))
	if !found || strings.ContainsFunc(raw, notBase64URL) {
		return "", 0, 0, nil, false // the decoder skips CR and LF; a cursor has exactly one spelling
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) < 16+CursorTagSize {
		return "", 0, 0, nil, false
	}
	n := len(b) - 16 - CursorTagSize
	sub = string(b[:n])
	if ids.Check(ids.PrefixSubscription, sub) != nil {
		return "", 0, 0, nil, false
	}
	return sub, binary.BigEndian.Uint64(b[n : n+8]), binary.BigEndian.Uint64(b[n+8 : n+16]), b[n+16:], true
}
