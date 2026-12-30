package opruntime

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

var (
	_ kit.ContentTagger = (*describeCtx)(nil)
	_ kit.ContentTagger = (*runCtx)(nil)
	_ kit.ContentTagger = (*opReadCtx)(nil)
)

// ContentTag implements kit.ContentTagger.
func (c *describeCtx) ContentTag(label string, content []byte) (string, error) {
	return c.rd.contentTag(c, label, content)
}

// CheckContentTag implements kit.ContentTagger.
func (c *describeCtx) CheckContentTag(label string, content []byte, tag string) (bool, error) {
	return c.rd.checkContentTag(c, label, content, tag)
}

// ContentTag implements kit.ContentTagger: a read op run by ReadOp gives the tag its own call gives.
func (c *opReadCtx) ContentTag(label string, content []byte) (string, error) {
	return c.rd.contentTag(c, label, content)
}

// CheckContentTag implements kit.ContentTagger.
func (c *opReadCtx) CheckContentTag(label string, content []byte, tag string) (bool, error) {
	return c.rd.checkContentTag(c, label, content, tag)
}

// contentTag is the tag of content under the workspace's current tag key.
func (rd *reader) contentTag(ctx context.Context, label string, content []byte) (string, error) {
	keys := rd.rt.cfg.ContentTags
	if keys == nil {
		return "", kelso.New(problem.Internal, "no content tag key")
	}
	key, _, err := keys.CursorKey(ctx, rd.p.Workspace)
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "content tag key")
	}
	return hex.EncodeToString(rd.tagMAC(key, label, content)), nil
}

// checkContentTag checks tag under the current key, then under each earlier one that still checks (ADR-0053): a tag
// is 64 hex digits, as the op's schema has them, and has no room for the key's version.
func (rd *reader) checkContentTag(ctx context.Context, label string, content []byte, tag string) (bool, error) {
	keys := rd.rt.cfg.ContentTags
	if keys == nil {
		return false, kelso.New(problem.Internal, "no content tag key")
	}
	got, err := hex.DecodeString(tag)
	if err != nil {
		return false, nil //nolint:nilerr // not a tag, so not this content's
	}
	key, v, err := keys.CursorKey(ctx, rd.p.Workspace)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "content tag key")
	}
	for {
		if hmac.Equal(got, rd.tagMAC(key, label, content)) {
			return true, nil
		}
		if v <= 1 {
			return false, nil
		}
		v--
		if key, err = keys.CursorKeyVersion(ctx, rd.p.Workspace, v); err != nil {
			return false, nil //nolint:nilerr // a retired version checks nothing: the caller reads the content again
		}
	}
}

// tagMAC is HMAC-SHA-256 over the connection, the label and the content's SHA-256, the first two prefixed with their
// uint32 big-endian length.
func (rd *reader) tagMAC(key []byte, label string, content []byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, f := range []string{string(rd.conn.Ref.ID), label} {
		_, _ = m.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f)))) //nolint:gosec // an id and a constant
		_, _ = m.Write([]byte(f))
	}
	sum := sha256.Sum256(content)
	_, _ = m.Write(sum[:])
	return m.Sum(nil)
}
