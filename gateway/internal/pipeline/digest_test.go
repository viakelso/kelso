package pipeline_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen/filter"
)

func hexSum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// downloadCatalog is the world's catalog with its read op as a download op whose text is filtered.
type downloadCatalog struct{ core.Catalog }

func (c downloadCatalog) Resolve(ctx context.Context, p core.Principal, conn, op string, v int) (core.OpDef, kit.AnyOp, error) {
	def, impl, err := c.Catalog.Resolve(ctx, p, conn, op, v)
	def.Op.Transfer = core.TransferDownload
	return def, impl, err
}

func (downloadCatalog) FieldMap(context.Context, core.WorkspaceID, core.OpDef) (*manifest.ContentMap, error) {
	return &manifest.ContentMap{FreeText: []string{"content.text"}}, nil
}

// inlineRuntime answers every run with an inline file of text, as the op runtime does.
type inlineRuntime struct {
	core.OpRuntime
	text string
}

func (r inlineRuntime) Run(context.Context, core.RunRequest) (core.RunResult, error) {
	out, err := json.Marshal(kit.FileResult{File: kit.FileInfo{Name: "notes.txt"}, Content: kit.FileContent{
		Deliver: kit.DeliverInline, Class: kit.ClassText, Screened: true, Text: r.text, SHA256: hexSum(r.text)}})
	return core.RunResult{Output: out, File: audit.File{Deliver: kit.DeliverInline, SHA256: hexSum(r.text),
		SHA256Source: hexSum(r.text)}}, err
}

// The digest an inline download returns, and the one its call entry holds, are of the text the caller got, not of the
// file as the service has it. Text the filter left alone keeps its digest.
func TestInlineFileDigestIsOfTheTextShown(t *testing.T) {
	const removed = "[kelso:removed otp]"
	for name, text := range map[string]string{"a removed code": "Your verification code is 482913", "nothing removed": "The meeting is at noon."} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = allowAll
			cat := downloadCatalog{w.cat}
			p := w.with(func(c *pipeline.Config) {
				c.Catalog, c.FieldMaps, c.Runtime, c.Filter = cat, cat, inlineRuntime{w.rt, text}, filter.New()
			})
			resp, err := w.callOn(p, "github.repo.get", repoIn)
			if err != nil {
				t.Fatal(err)
			}
			var got kit.FileResult
			if err := json.Unmarshal(resp.Output, &got); err != nil {
				t.Fatal(err)
			}
			filtered := strings.Contains(got.Content.Text, removed)
			if filtered != (name == "a removed code") || !filtered && got.Content.Text != text {
				t.Fatalf("text %q", got.Content.Text)
			}
			if want := hexSum(got.Content.Text); got.Content.SHA256 != want {
				t.Errorf("content.sha256 %q, want that of the text shown, %q", got.Content.SHA256, want)
			}
			if filtered && strings.Contains(string(resp.Output), hexSum(text)) {
				t.Errorf("the result holds the digest of the text before the filter: %s", resp.Output)
			}
			es := w.audit.Entries()
			f, ok := es[len(es)-1].Fields["file"].(audit.File)
			if !ok || f.SHA256 != hexSum(got.Content.Text) || f.SHA256Source != hexSum(text) {
				t.Errorf("call entry's file %+v", es[len(es)-1].Fields["file"])
			}
		})
	}
}

// A call that fails while its answer is screened delivered nothing: its entry has no digest of delivered bytes.
func TestInlineFileDigestAfterFailedScreening(t *testing.T) {
	const text = "Your verification code is 482913"
	w := newWorld(t)
	w.policy.Func = allowAll
	cat := downloadCatalog{w.cat}
	p := w.with(func(c *pipeline.Config) {
		c.Catalog, c.FieldMaps, c.Runtime, c.Taints = cat, cat, inlineRuntime{w.rt, text}, goneSession{}
	})
	if _, err := w.callOn(p, "github.repo.get", repoIn); err == nil {
		t.Fatal("the call went through")
	}
	es := w.audit.Entries()
	if f, ok := es[len(es)-1].Fields["file"].(audit.File); !ok || f.SHA256 != "" || f.SHA256Source != hexSum(text) {
		t.Errorf("failed call's file %+v", es[len(es)-1].Fields["file"])
	}
}
