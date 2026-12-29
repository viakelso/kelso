package httpapi

import (
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// genApprovalFile is the file block of a held download's or upload's card (approvals/file_card.go).
func genApprovalFile(f *core.ApprovalFile) *gen.ApprovalFile {
	if f == nil {
		return nil
	}
	out := &gen.ApprovalFile{Type: nonEmpty(f.Type), Name: nonEmpty(f.Name), Stage: nonEmpty(f.Stage),
		Sha256: nonEmpty(f.SHA256), SniffedType: nonEmpty(f.Sniffed), Preview: nonEmpty(f.Preview)}
	if f.Deliver != "" {
		d := gen.ApprovalFileDeliver(f.Deliver)
		out.Deliver = &d
	}
	if f.Class != "" {
		c := gen.ApprovalFileClass(f.Class)
		out.Class = &c
	}
	if f.Size != nil {
		s := int(*f.Size)
		out.Size = &s
	}
	if f.Direction != "" {
		d := gen.ApprovalFileDirection(f.Direction)
		out.Direction = &d
	}
	if f.Unscanned != "" {
		u := gen.ApprovalFileUnscanned(f.Unscanned)
		out.Unscanned = &u
	}
	if len(f.Findings) > 0 {
		fs := append([]string(nil), f.Findings...)
		out.Findings = &fs
	}
	if len(f.Files) > 0 {
		files := make([]gen.ApprovalFile, len(f.Files))
		for i := range f.Files {
			files[i] = *genApprovalFile(&f.Files[i])
		}
		out.Files = &files
	}
	return out
}
