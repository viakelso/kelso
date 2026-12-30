package opruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
)

// tagKeys are the tag keys of a workspace whose current version is cur and whose versions from oldest on still check.
type tagKeys struct{ cur, oldest uint32 }

func (k tagKeys) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return []byte{byte(k.cur)}, k.cur, nil
}

func (k tagKeys) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v < k.oldest {
		return nil, errors.New("retired")
	}
	return []byte{byte(v)}, nil
}

// A content tag is of one content, label and connection, under a key: it isn't the content's plain digest. It still
// checks after a rotation of the key, until the version it was made under is retired.
func TestContentTag(t *testing.T) {
	ctx := context.Background()
	on := func(con string, k CursorKeys) *reader {
		return &reader{rt: &Runtime{cfg: Config{ContentTags: k}}, conn: catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(con)}}}
	}
	content := []byte("Your verification code is 482913")
	tag, err := on("con_a", tagKeys{2, 1}).contentTag(ctx, "draft", content)
	if err != nil || len(tag) != 64 {
		t.Fatalf("tag %q %v", tag, err)
	}
	sum := sha256.Sum256(content)
	for name, c := range map[string]struct {
		rd      *reader
		label   string
		content []byte
		tag     string
		want    bool
	}{
		"its own":            {on("con_a", tagKeys{2, 1}), "draft", content, tag, true},
		"after a rotation":   {on("con_a", tagKeys{4, 2}), "draft", content, tag, true},
		"version retired":    {on("con_a", tagKeys{4, 3}), "draft", content, tag, false},
		"other content":      {on("con_a", tagKeys{2, 1}), "draft", []byte("Your verification code is 482914"), tag, false},
		"other label":        {on("con_a", tagKeys{2, 1}), "other", content, tag, false},
		"another connection": {on("con_b", tagKeys{2, 1}), "draft", content, tag, false},
		"the plain digest":   {on("con_a", tagKeys{2, 1}), "draft", content, hex.EncodeToString(sum[:]), false},
		"not hex":            {on("con_a", tagKeys{2, 1}), "draft", content, "zz", false},
	} {
		if ok, err := c.rd.checkContentTag(ctx, c.label, c.content, c.tag); err != nil || ok != c.want {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	if _, err := on("con_a", nil).contentTag(ctx, "draft", content); err == nil {
		t.Error("a tag without a key")
	}
	if ok, err := on("con_a", nil).checkContentTag(ctx, "draft", content, tag); err == nil || ok {
		t.Error("a check without a key")
	}
}
