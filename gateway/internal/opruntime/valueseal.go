package opruntime

import (
	"context"
	"encoding/binary"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/aead"
)

var (
	_ kit.ValueSealer = (*describeCtx)(nil)
	_ kit.ValueSealer = (*runCtx)(nil)
	_ kit.ValueSealer = (*opReadCtx)(nil)
)

// SealValue implements kit.ValueSealer.
func (c *describeCtx) SealValue(plaintext, aad []byte) ([]byte, error) {
	return c.rd.sealValue(c, plaintext, aad)
}

// OpenValue implements kit.ValueSealer.
func (c *describeCtx) OpenValue(sealed, aad []byte) ([]byte, bool, error) {
	return c.rd.openValue(c, sealed, aad)
}

// SealValue implements kit.ValueSealer.
func (c *opReadCtx) SealValue(plaintext, aad []byte) ([]byte, error) {
	return c.rd.sealValue(c, plaintext, aad)
}

// OpenValue implements kit.ValueSealer.
func (c *opReadCtx) OpenValue(sealed, aad []byte) ([]byte, bool, error) {
	return c.rd.openValue(c, sealed, aad)
}

// sealValue seals under the workspace's current value key: the key's version (4 bytes, big endian), then the nonce and
// the ciphertext. The associated data binds the version too.
func (rd *reader) sealValue(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	keys := rd.rt.cfg.Values
	if keys == nil {
		return nil, kelso.New(problem.Internal, "no value key")
	}
	key, v, err := keys.CursorKey(ctx, rd.p.Workspace)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "value key")
	}
	sealed, err := aead.SealWithKey(key, plaintext, valueAAD(v, aad))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "seal a value")
	}
	return append(binary.BigEndian.AppendUint32(nil, v), sealed...), nil
}

// openValue opens a value under the version it names, while that version still checks.
func (rd *reader) openValue(ctx context.Context, sealed, aad []byte) ([]byte, bool, error) {
	keys := rd.rt.cfg.Values
	if keys == nil {
		return nil, false, kelso.New(problem.Internal, "no value key")
	}
	if len(sealed) < 4 {
		return nil, false, nil
	}
	v := binary.BigEndian.Uint32(sealed[:4])
	key, err := keys.CursorKeyVersion(ctx, rd.p.Workspace, v)
	if errors.Is(err, ErrKeyVersion) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, kelso.Wrap(problem.Internal, err, "value key")
	}
	plain, err := aead.OpenWithKey(key, sealed[4:], valueAAD(v, aad))
	return plain, err == nil, nil //nolint:nilerr // it doesn't open: not this item's value
}

func valueAAD(v uint32, aad []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte("kelso-sealed-value-v1\x00"), v), aad...)
}
