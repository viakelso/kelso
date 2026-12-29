package approvals

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
)

// Held downloads (25 Approvals). A download op that delivers content (inline or handle) is held with a statement that
// covers its file step only:
//
//   - dh, the descriptor hash of the call's input, as for every approval;
//   - bind, the file route's path parameters as Describe's metadata read found them (the op's manifest bind), so
//     the approval names the file the approver saw and can't be spent on another file of the same item;
//   - n = 3, the handle's maximum number of file steps (one per attempt); an inline call uses one;
//   - no rh: the file step's request can't be known exactly when the approver is asked (a fresh signed query, a
//     re-read file path).
//
// The metadata step's declared reads stay outside the approval: their grants carry neither dh nor rh and don't
// count against n. The card shows the file's name (the preview's text, so it is masked like any preview and
// display-escaped, confusables flagged, never truncated), its size, declared type, class and the delivery.

// FileStatementN is n of a held download's statement.
const FileStatementN = 3

// fileCard is the file block of a held download's card, kept in approvals.context.
type fileCard struct {
	Deliver string `json:"deliver,omitempty"`
	Class   string `json:"class,omitempty"`
	Type    string `json:"type,omitempty"`
	Size    *int64 `json:"size,omitempty"`
	// An upload's staged file.
	Direction string   `json:"direction,omitempty"`
	Name      string   `json:"name,omitempty"`
	Stage     string   `json:"stage,omitempty"`
	SHA256    string   `json:"sha256,omitempty"`
	Sniffed   string   `json:"sniffed,omitempty"`
	Findings  []string `json:"findings,omitempty"`
	Unscanned string   `json:"unscanned,omitempty"`
	Preview   string   `json:"preview,omitempty"`
	// Files are the staged files of an upload of several, each with its own facts.
	Files []fileCard `json:"files,omitempty"`
}

// isFileHold reports whether d is a download that delivers content.
func isFileHold(d core.Descriptor) bool {
	return d.Op != nil && d.Op.Transfer == "download" && d.File != nil &&
		(d.File.Deliver == kit.DeliverInline || d.File.Deliver == kit.DeliverHandle)
}

// newFileCard is the card's file block for a held download, nil for anything else.
func newFileCard(d core.Descriptor) *fileCard {
	if c := newUploadCard(d); c != nil {
		return c
	}
	if d.Op == nil || d.Op.Transfer != "download" || d.File == nil {
		return nil
	}
	c := &fileCard{Deliver: d.File.Deliver, Class: d.File.Class, Type: d.File.Type}
	if d.File.Size != nil {
		s := *d.File.Size
		c.Size = &s
	}
	return c
}

func (c *fileCard) view(dp *display) *core.ApprovalFile {
	if c == nil {
		return nil
	}
	out := &core.ApprovalFile{Deliver: dp.line("file.deliver", c.Deliver), Class: dp.line("file.class", c.Class),
		Type: dp.line("file.type", c.Type)}
	if c.Direction == core.FileUpload {
		out.Direction, out.Stage, out.SHA256, out.Unscanned = c.Direction, c.Stage, c.SHA256, c.Unscanned
		out.Name = dp.line("file.name", c.Name)
		out.Sniffed = dp.line("file.sniffed_type", c.Sniffed)
		out.Preview = dp.text("file.preview", c.Preview)
		for _, f := range c.Findings {
			out.Findings = append(out.Findings, dp.line("file.findings", f))
		}
		for i := range c.Files {
			out.Files = append(out.Files, *c.Files[i].view(dp))
		}
	}
	if c.Size != nil {
		s := *c.Size
		out.Size = &s
	}
	return out
}

// FileHold shapes the hold of a download that delivers content (see the comment at the top of this file): n = 3,
// bind from the file descriptor, no rh and no bh. It returns the preview to mask and show (the file name as its
// text, and notes on the content) and true; for any other hold it changes nothing and returns false.
func FileHold(h *core.HoldRequest) (kit.Preview, bool) {
	d := h.Descriptor
	if !isFileHold(d) {
		return kit.Preview{}, false
	}
	h.N, h.RH, h.BH = FileStatementN, nil, nil
	h.Bind = maps.Clone(d.File.Bind)
	if h.Bind == nil {
		h.Bind = map[string]string{}
	}
	pv := kit.Preview{Text: d.File.Name}
	size := "size unknown"
	if d.File.Size != nil {
		size = strconv.FormatInt(*d.File.Size, 10) + " bytes"
	}
	typ := d.File.Type
	if typ == "" {
		typ = "no declared type"
	}
	pv.RiskNotes = append(pv.RiskNotes, fmt.Sprintf("file content, delivered %s: %s, %s", d.File.Deliver, typ, size))
	if d.File.Class != string(core.FileClassText) {
		pv.RiskNotes = append(pv.RiskNotes, "binary content: kelso does not screen it; treat it as untrusted")
	}
	pv.RiskNotes = append(pv.RiskNotes, fmt.Sprintf("the approval covers up to %d transfers of this file only", FileStatementN))
	return pv, true
}

// Held uploads (25 Approvals). The card shows the staged file's facts: the name, size, declared and detected type and
// class, the SHA-256 in full, the content findings or why it wasn't scanned, and a masked preview. The statement's bind
// names the stage and its hash (file.stage, file.sha256) next to the op's own bind, and dh covers the input with the
// hash filled in; n stays the op's number of requests.

// newUploadCard is the card's file block for a held upload, nil for anything else. An upload of several files sums
// them up in the block (the name says how many, the size is the total) and lists every file with its name, size,
// types, hash, findings and preview.
func newUploadCard(d core.Descriptor) *fileCard {
	if d.Op == nil || d.Op.Transfer != core.TransferUpload || d.File == nil || d.File.Stage == nil {
		return nil
	}
	staged := d.File.Staged()
	if len(staged) == 1 {
		return stageCard(staged[0], d.File.Findings)
	}
	c := &fileCard{Direction: core.FileUpload, Class: d.File.Class, Size: d.File.Size, Name: d.File.Name,
		Findings: d.File.Findings, Unscanned: d.File.Unscanned}
	for _, f := range staged {
		c.Files = append(c.Files, *stageCard(f, findingKinds(f.Findings)))
	}
	return c
}

// stageCard is the card block of one staged file.
func stageCard(f *core.StageFacts, findings []string) *fileCard {
	size := f.Size
	return &fileCard{Direction: core.FileUpload, Class: string(f.Class), Type: f.Declared, Size: &size, Name: f.Name,
		Stage: string(f.ID), SHA256: f.SHA256, Sniffed: f.Type, Findings: findings, Unscanned: f.Unscanned,
		Preview: f.Preview}
}

// findingKinds is a stage's finding kinds, each once ("kind" or "kind:label").
func findingKinds(fs []core.StageFinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range fs {
		k := x.Kind
		if x.Label != "" {
			k += ":" + x.Label
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// UploadHold adds an upload's stages and hashes to the hold's bind and its notes to the preview: file.stage and
// file.sha256 for one file, files.<i>.stage and files.<i>.sha256 for each of several.
func UploadHold(h *core.HoldRequest) {
	d := h.Descriptor
	staged := d.File.Staged()
	if len(staged) == 0 {
		return
	}
	if h.Bind == nil {
		h.Bind = map[string]string{}
	}
	for i, f := range staged {
		key := "file."
		if len(staged) > 1 {
			key = "files." + strconv.Itoa(i) + "."
		}
		h.Bind[key+"stage"], h.Bind[key+"sha256"] = string(f.ID), f.SHA256
		h.Preview.RiskNotes = append(h.Preview.RiskNotes, fmt.Sprintf("uploads %s (%d bytes, %s, sha256 %s)",
			f.Name, f.Size, f.Type, f.SHA256))
	}
	if len(d.File.Findings) > 0 {
		h.Preview.RiskNotes = append(h.Preview.RiskNotes, "the file holds what looks like secrets: "+
			strings.Join(d.File.Findings, ", "))
	}
	switch d.File.Unscanned {
	case core.UnscannedBinary:
		h.Preview.RiskNotes = append(h.Preview.RiskNotes, "binary content: kelso can't see inside it")
	case core.UnscannedSize:
		h.Preview.RiskNotes = append(h.Preview.RiskNotes, "text over 2 MiB: kelso did not scan it")
	}
}
