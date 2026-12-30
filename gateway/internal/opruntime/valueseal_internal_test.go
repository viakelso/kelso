package opruntime

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/issued"
)

// valueKeys are the versions of a workspace's value key: the current one, and which still open.
type valueKeys struct {
	cur  uint32
	open []uint32
	down bool
}

func (k valueKeys) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return valueKey(k.cur), k.cur, nil
}

func (k valueKeys) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if k.down {
		return nil, errors.New("database unavailable")
	}
	for _, o := range k.open {
		if o == v {
			return valueKey(v), nil
		}
	}
	return nil, ErrKeyVersion
}

func valueKey(v uint32) []byte { return append(make([]byte, 31), byte(v)) }

// A sealed value opens for its own item on its own connection while its key does, and for nothing else; keys that
// can't be read are an error. Two sealings of one value differ.
func TestSealedValue(t *testing.T) {
	const sha = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
	on := func(con string, k CursorKeys) kit.Ctx {
		return &describeCtx{Context: issued.WithMinted(context.Background()), conn: kit.Connection{ID: con},
			rd: &reader{rt: &Runtime{cfg: Config{Values: k}}}}
	}
	now := valueKeys{cur: 2, open: []uint32{1, 2}}
	ctx := on("con_a", now)
	a, err := kit.SealValue(ctx, sha, "blob", "acme/api", "README.md")
	if err != nil {
		t.Fatal(err)
	}
	b, err := kit.SealValue(ctx, sha, "blob", "acme/api", "README.md")
	if err != nil || a == b {
		t.Fatalf("sealed twice: %q %q %v", a, b, err)
	}
	if got := issued.Paths(ctx, map[string]any{"sha": a}); !got["sha"] {
		t.Errorf("screening would treat the sealed value as text")
	}
	changed := []byte(a)
	changed[len(changed)-2] ^= 1
	for name, c := range map[string]struct {
		ctx    kit.Ctx
		sealed string
		item   []string
		want   bool
	}{
		"its own":            {ctx, a, []string{"blob", "acme/api", "README.md"}, true},
		"after a rotation":   {on("con_a", valueKeys{cur: 4, open: []uint32{2, 4}}), a, []string{"blob", "acme/api", "README.md"}, true},
		"key retired":        {on("con_a", valueKeys{cur: 4, open: []uint32{3, 4}}), a, []string{"blob", "acme/api", "README.md"}, false},
		"another path":       {ctx, a, []string{"blob", "acme/api", "COPY.md"}, false},
		"another repository": {ctx, a, []string{"blob", "acme/web", "README.md"}, false},
		"shifted fields":     {ctx, a, []string{"blob", "acme/apiREADME.md", ""}, false},
		"another connection": {on("con_b", now), a, []string{"blob", "acme/api", "README.md"}, false},
		"changed":            {ctx, string(changed), []string{"blob", "acme/api", "README.md"}, false},
		"the plain value":    {ctx, sha, []string{"blob", "acme/api", "README.md"}, false},
		"too short":          {ctx, issued.SealedPrefix + "AAAA", []string{"blob", "acme/api", "README.md"}, false},
	} {
		v, ok, err := kit.OpenValue(c.ctx, c.sealed, c.item...)
		if err != nil || ok != c.want || ok && v != sha {
			t.Errorf("%s: %q %v %v", name, v, ok, err)
		}
	}
	if _, ok, err := kit.OpenValue(on("con_a", valueKeys{cur: 2, down: true}), a, "blob", "acme/api", "README.md"); err == nil || ok {
		t.Errorf("keys that can't be read: %v %v", ok, err)
	}
	if _, err := kit.SealValue(on("con_a", nil), sha, "blob"); err == nil {
		t.Error("sealed without a key")
	}
}
