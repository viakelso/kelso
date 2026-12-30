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

// tagKeys are the versions of a workspace's tag key that still check, the current one first.
type tagKeys []byte

func (k tagKeys) ContentTagKey(context.Context, core.WorkspaceID) ([]byte, error) { return k[:1], nil }
func (k tagKeys) ContentTagKeys(context.Context, core.WorkspaceID) ([][]byte, error) {
	var out [][]byte
	for i := range k {
		out = append(out, k[i:i+1])
	}
	return out, nil
}

// noTagKeys can make a tag, but the versions that check can't be read.
type noTagKeys struct{ tagKeys }

func (noTagKeys) ContentTagKeys(context.Context, core.WorkspaceID) ([][]byte, error) {
	return nil, errors.New("database unavailable")
}

// A content tag is of one content, label and connection, under a key: it isn't the content's plain digest. It still
// checks after a rotation of the key, until the version it was made under is retired.
func TestContentTag(t *testing.T) {
	ctx := context.Background()
	on := func(con string, k ContentTagKeys) *reader {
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
		"after a rotation":   {on("con_a", tagKeys{4, 3, 2}), "draft", content, tag, true},
		"after a gap":        {on("con_a", tagKeys{4, 2}), "draft", content, tag, true},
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
	if ok, err := on("con_a", noTagKeys{tagKeys{2, 1}}).checkContentTag(ctx, "draft", content, tag); err == nil || ok {
		t.Errorf("keys that can't be read: %v %v", ok, err)
	}
	if _, err := on("con_a", nil).contentTag(ctx, "draft", content); err == nil {
		t.Error("a tag without a key")
	}
	if ok, err := on("con_a", nil).checkContentTag(ctx, "draft", content, tag); err == nil || ok {
		t.Error("a check without a key")
	}
}
