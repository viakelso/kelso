package tokens

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// A MAC key rotation reaches DPoP nonces within nonceRecheck, also inside an epoch the cache already holds: after
// keys rotate-mac --revoke-previous, no replica keeps issuing or accepting nonces under the revoked key for the rest
// of the epoch (ADR-0053).
func TestNonceFollowsMACKeyRotation(t *testing.T) {
	key := []byte("v1")
	n := &nonceSource{cache: map[nonceKey]nonceTag{}, mac: func(_ context.Context, _ ids.WorkspaceID, label string, data []byte) ([]byte, error) {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(label))
		m.Write(data)
		return m.Sum(nil), nil
	}}
	ctx, wsp := context.Background(), ids.WorkspaceID("wsp_test")
	t0 := time.Unix(int64(nonceEpoch/time.Second)*1000, 0) // the start of an epoch
	old, err := n.current(ctx, wsp, t0)
	if err != nil {
		t.Fatal(err)
	}
	key = []byte("v2") // revoked: the workspace's MAC key is now another one
	if ok, err := n.valid(ctx, wsp, old, t0.Add(nonceRecheck/2)); err != nil || !ok {
		t.Fatalf("inside the recheck: %v %v", ok, err)
	}
	at := t0.Add(nonceRecheck + time.Second) // same epoch, past the recheck
	if ok, err := n.valid(ctx, wsp, old, at); err != nil || ok {
		t.Fatalf("a nonce made under the revoked key still checks: %v %v", ok, err)
	}
	fresh, err := n.current(ctx, wsp, at)
	if err != nil || fresh == old {
		t.Fatalf("the nonce handed out is still the revoked key's: %v", err)
	}
	if ok, err := n.valid(ctx, wsp, fresh, at); err != nil || !ok {
		t.Fatalf("the new key's nonce: %v %v", ok, err)
	}
}
