package core

import (
	"context"
	"io"
	"time"
)

// StageID names a staged upload (stg_…; docs/design/25-files.md, Uploads).
type StageID string

// Upload limits of 25 Staging.
const (
	StageTTL        = 30 * time.Minute // a stage's lifetime while unused
	StageChunk      = 256 << 10        // staged bytes are sealed and stored in chunks of this size
	StageMaxBytes   = 100 << 20        // the global cap on one staged file
	StageDefaultMax = 25 << 20         // files.upload.max_bytes when the policy says nothing
	// StageWorkspaceQuota is the workspace's staged bytes at once, each stage counted as at least one StageChunk:
	// it bounds the open stages too (4096 at most), with no count of its own.
	StageWorkspaceQuota = 1 << 30
	StageScanMax        = 2 << 20 // a text-like stage is scanned by the detectors up to this size
	StageNameMax        = 255     // bytes of a staged file's name
)

// Reasons a stage is marked unscanned.
const (
	UnscannedSize   = "size"   // text-like, over StageScanMax
	UnscannedBinary = "binary" // binary: only kelso's prefixes and PEM armour were looked for
)

// StageFinding is one content finding of a stage: its kind and label and the line it is on, never the value.
type StageFinding struct {
	Kind  string `json:"kind"`
	Label string `json:"label,omitempty"`
	Line  int    `json:"line,omitempty"`
}

// StageFacts are what kelso computed from the staged bytes: what the decision, the descriptor and the approval card
// read. The caller's claims are only Name and Declared.
type StageFacts struct {
	ID        StageID        `json:"stage"`
	Name      string         `json:"name"`
	Size      int64          `json:"size"`
	SHA256    string         `json:"sha256"` // lower-case hex
	Declared  string         `json:"declared_type,omitempty"`
	Sniffed   string         `json:"sniffed_type,omitempty"`
	Type      string         `json:"type"` // the safe type
	Class     FileClass      `json:"class"`
	TextLike  bool           `json:"text_like,omitempty"`
	Findings  []StageFinding `json:"findings,omitempty"`
	Unscanned string         `json:"unscanned,omitempty"` // UnscannedSize, UnscannedBinary or ""
	Preview   string         `json:"preview,omitempty"`   // a safe, screened text preview or an image's dimensions
	ExpiresAt time.Time      `json:"expires_at"`
}

// StageSpec is what a client sends with a stage's bytes.
type StageSpec struct {
	Chain    Chain
	JKT      string // the creating token's DPoP key; "" when not DPoP-bound
	Name     string
	Declared string // the declared Content-Type
	MaxBytes int64  // files.upload.max_bytes; 0 uses StageDefaultMax, never over StageMaxBytes
}

// StageDeleteReason is why a stage was deleted (file.stage_deleted).
type StageDeleteReason string

const (
	StageExecuted  StageDeleteReason = "executed"
	StageFailed    StageDeleteReason = "failed"
	StageDenied    StageDeleteReason = "denied"
	StageCancelled StageDeleteReason = "cancelled"
	StageExpired   StageDeleteReason = "expired"
)

// FileStages is the staged-upload store (files.Stages).
type FileStages interface {
	// Create reads body to its end (bounded memory), seals and stores it, and answers the stage's facts.
	Create(ctx context.Context, wsp WorkspaceID, spec StageSpec, body io.Reader) (StageFacts, error)
	// Facts answers a stage's facts to the chain (and DPoP key) that staged it; anyone else gets not_found. A stage
	// bound to another call is stage_in_use (conflict) unless call is that call.
	Facts(ctx context.Context, wsp WorkspaceID, id StageID, chain Chain, jkt string, call CallID) (StageFacts, error)
	// Bind binds a ready stage to one call (single use) and keeps it until until (never before now+StageTTL).
	Bind(ctx context.Context, wsp WorkspaceID, id StageID, call CallID, until time.Time) error
	// Open reads a bound stage's plaintext, re-hashing it: the reader fails at its end unless the size and SHA-256
	// equal the stage's facts.
	Open(ctx context.Context, wsp WorkspaceID, id StageID, call CallID) (io.ReadCloser, error)
	// Delete deletes a stage and its chunks.
	Delete(ctx context.Context, wsp WorkspaceID, id StageID, reason StageDeleteReason) error
}
