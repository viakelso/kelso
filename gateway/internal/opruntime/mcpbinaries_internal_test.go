package opruntime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

type mcpBinPolicy struct {
	FilePolicy
	declared []string
}

func (p *mcpBinPolicy) CheckBinary(_ context.Context, _ core.WorkspaceID, _ core.ConnectionRef, declared string, b []byte) (string, bool, error) {
	p.declared = append(p.declared, declared)
	switch b[0] {
	case 0xff:
		return "decoded", true, nil
	case 'X':
		return "", false, kelso.New(problem.FileTypeRefused, "files.binary")
	}
	return "", false, nil
}

// A tool's answer goes through the files rules by MCP content type, with the block's mimeType: an image the rules
// refuse is emptied and named in withheld_fields, text behind a byte order mark is given back for screening, a
// binary the rules let through is left for the content filter, and structuredContent's "data" (no mimeType) is never
// checked; a non-conformant block with a mimeType and a blob without a uri are checked too.
func TestCheckMCPBinaries(t *testing.T) {
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	refused := b64([]byte{'X', 0, 0xfe})
	allowed := b64([]byte{0x89, 'P', 0, 0xfe})
	bom := b64([]byte{0xff, 0xfe, 'h', 0})
	out := `{"result":{"content":[` +
		`{"type":"image","mimeType":"image/x-refused","data":"` + refused + `"},` +
		`{"type":"audio","mimeType":"audio/wav","data":"` + allowed + `"},` +
		`{"type":"resource","resource":{"uri":"f://t.txt","mimeType":"text/plain","blob":"` + bom + `"}},` +
		`{"type":"video","mimeType":"video/x-refused","data":"` + refused + `"},` +
		`{"type":"resource","resource":{"mimeType":"application/x-refused","blob":"` + refused + `"}}],` +
		`"structuredContent":{"data":"` + refused + `","n":9007199254740993}}}`
	pol := &mcpBinPolicy{}
	r := &Runtime{cfg: Config{Files: &Files{Policy: pol}}}
	got := r.checkMCPBinaries(context.Background(), core.Descriptor{}, []byte(out))
	var a struct {
		Result struct {
			Content []struct {
				Data     string `json:"data"`
				Resource struct {
					Blob string `json:"blob"`
				} `json:"resource"`
			} `json:"content"`
			Structured struct {
				Data string      `json:"data"`
				N    json.Number `json:"n"`
			} `json:"structuredContent"`
		} `json:"result"`
		Withheld map[string]string `json:"withheld_fields"`
	}
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatal(err)
	}
	c := a.Result.Content
	if c[0].Data != "" || c[1].Data != allowed || c[2].Resource.Blob != b64([]byte("decoded")) {
		t.Fatalf("answer %s", got)
	}
	if a.Result.Structured.Data != refused || a.Result.Structured.N != "9007199254740993" {
		t.Fatalf("structuredContent changed: %s", got)
	}
	// Fail closed: a block under a type the spec doesn't name that declares a mimeType, and a blob without a uri.
	if c[3].Data != "" || c[4].Resource.Blob != "" {
		t.Fatalf("non-conformant binaries weren't checked: %s", got)
	}
	if len(a.Withheld) != 3 || a.Withheld["result.content[0].data"] != string(problem.FileTypeRefused) ||
		a.Withheld["result.content[3].data"] != string(problem.FileTypeRefused) ||
		a.Withheld["result.content[4].resource.blob"] != string(problem.FileTypeRefused) {
		t.Fatalf("withheld_fields %v", a.Withheld)
	}
	if len(pol.declared) != 5 || pol.declared[0] != "image/x-refused" {
		t.Fatalf("declared types %v", pol.declared)
	}
	// No files policy: the content filter alone decides.
	r = &Runtime{cfg: Config{}}
	if got := r.checkMCPBinaries(context.Background(), core.Descriptor{}, []byte(out)); string(got) != out {
		t.Fatalf("no policy changed the answer: %s", got)
	}
}
