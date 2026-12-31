package audit

import (
	"context"
	"encoding/hex"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// Staged upload entries (docs/design/25-files.md, Audit). No content and no clear file name reach the log: the name is
// its length and keyed hash, as for downloads.
const (
	EventFileStaged       = "file.staged"        // AuditCall: a stage was created, with its facts and finding kinds
	EventFileStageDeleted = "file.stage_deleted" // AuditSystem: a stage was deleted, with the reason
)

// StagedEntry is the file.staged entry of a stage created by p.
func StagedEntry(ctx context.Context, namer FileNamer, p core.Principal, f core.StageFacts, now time.Time) core.AuditEntry {
	sum, _ := hex.DecodeString(f.SHA256)
	obj := FileObject(ctx, namer, p.Workspace, FileFacts{Name: f.Name, TypeDeclared: f.Declared, TypeSniffed: f.Sniffed,
		Class: string(f.Class), Size: f.Size, SHA256: sum})
	kinds := make([]string, 0, len(f.Findings))
	for _, x := range f.Findings {
		k := x.Kind
		if x.Label != "" {
			k += ":" + x.Label
		}
		kinds = append(kinds, k)
	}
	fields := map[string]any{"stage": string(f.ID), "file": obj, "findings": kinds,
		"principal": string(p.ID), "expires_at": f.ExpiresAt}
	if f.Unscanned != "" {
		fields["unscanned"] = f.Unscanned
	}
	AddAccess(fields, p.Access)
	return core.AuditEntry{Workspace: p.Workspace, Kind: core.AuditCall, Event: EventFileStaged, Time: now,
		Fields: fields}
}

// StageDeletedEntry is the file.stage_deleted entry of a stage.
func StageDeletedEntry(wsp core.WorkspaceID, id core.StageID, why core.StageDeleteReason, now time.Time) core.AuditEntry {
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: EventFileStageDeleted, Time: now,
		Fields: map[string]any{"stage": string(id), "reason": string(why)}}
}
