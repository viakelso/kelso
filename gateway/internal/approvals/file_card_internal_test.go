package approvals

import (
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// An upload of several files: the card lists every file with its name, size and hash, the statement binds each
// stage and hash, and the notes name each file.
func TestUploadCardSeveralFiles(t *testing.T) {
	a := &core.StageFacts{ID: "stg_a", Name: "a.png", Size: 10, SHA256: strings.Repeat("a", 64), Type: "image/png",
		Class: core.FileClassBinary}
	b := &core.StageFacts{ID: "stg_b", Name: "b.pdf", Size: 20, SHA256: strings.Repeat("b", 64), Type: "application/pdf",
		Class: core.FileClassBinary, Findings: []core.StageFinding{{Kind: "secret"}}}
	size := int64(30)
	d := core.Descriptor{Op: &core.OpRef{ID: "x.files.send", Transfer: core.TransferUpload},
		File: &core.FileDescriptor{Direction: core.FileUpload, Class: "binary", Size: &size, Name: "2 files",
			Findings: []string{"secret"}, Stage: a, More: []*core.StageFacts{b}}}
	c := newUploadCard(d)
	if c == nil || len(c.Files) != 2 || c.Name != "2 files" || *c.Size != 30 {
		t.Fatalf("card %+v", c)
	}
	if c.Files[1].Name != "b.pdf" || c.Files[1].SHA256 != b.SHA256 || *c.Files[1].Size != 20 || c.Files[1].Stage != "stg_b" ||
		len(c.Files[1].Findings) != 1 {
		t.Fatalf("second file %+v", c.Files[1])
	}
	v := c.view(&display{})
	if len(v.Files) != 2 || v.Files[0].Name != "a.png" || v.Files[0].SHA256 != a.SHA256 {
		t.Fatalf("view %+v", v)
	}
	h := core.HoldRequest{Descriptor: d}
	UploadHold(&h)
	if h.Bind["files.0.stage"] != "stg_a" || h.Bind["files.1.sha256"] != b.SHA256 || h.Bind["file.stage"] != "" {
		t.Fatalf("bind %v", h.Bind)
	}
	notes := strings.Join(h.Preview.RiskNotes, "\n")
	if !strings.Contains(notes, "a.png (10 bytes") || !strings.Contains(notes, "b.pdf (20 bytes") {
		t.Fatalf("notes %s", notes)
	}
}
