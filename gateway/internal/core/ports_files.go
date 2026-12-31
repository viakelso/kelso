package core

import (
	"context"
	"io"
	"net/http"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/store"
)

// File download ports (docs/design/25-files.md). The contract names them files.Handles, files.Sniffer, files.Deliverer
// and files.Budget; they live here as FileHandles, FileSniffer, FileDeliverer and FileBudget, with fakes in
// core/fakes/files.go. Every hook that calls one is off while the port is nil: no download op is served (download ops
// answer deliver metadata only, and the handle route answers not available). Like ports.go these are contracts
// (docs/design/36-contracts.md, How a contract may change).

// FileHandleID is a file handle id, "fh_…" (ids.PrefixFileHandle).
type FileHandleID string

// File limits of 25 Handles and Streaming.
const (
	FileHandleTTL         = 10 * time.Minute // a handle's lifetime, and never past its approval statement's exp
	FileHandleMaxAttempts = 3                // fetch attempts per handle, so at most 3 file steps
	FileChunk             = 64 << 10         // bytes pass through memory in chunks of this size
	FileScreenMax         = 2 << 20          // a text-like file through a handle is buffered and screened up to this
	FileInlineMax         = 256 << 10        // deliver inline fetches a declared text type up to this size
	FileSniffBytes        = 512              // the head the sniffer reads
)

// File content classes.
type FileClass string

const (
	FileClassText   FileClass = "text"
	FileClassBinary FileClass = "binary"
)

// FileOutcome is how a handle's attempt ended (file_handles.outcome).
type FileOutcome string

const (
	FileDelivered FileOutcome = "delivered" // the transfer completed and the digest matched: the handle is used up
	FileRefused   FileOutcome = "refused"   // a re-decision, binding, fingerprint, type or size check refused
	FileFailed    FileOutcome = "failed"    // the broker or the transfer failed (stalled, cut, digest mismatch)
)

// FileFingerprint is what the metadata step saw (kit.Fingerprint): size (-1 unknown), declared type, version.
type FileFingerprint struct {
	Size    int64  `json:"size"`
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

// FileHandleSpec is what the gateway stores for a handle: the sealed op input, the decision's targets and the
// fingerprint, and nothing of the file. The op ref, the connection and the requester's session are not stored
// apart: the re-decision at fetch reads them from the sealed input's envelope, which the files service writes with
// the op input (op ref, connection id, session id and the input), so a handle needs no other column.
type FileHandleSpec struct {
	Call          CallID
	Access        FamilyID // the creating access (Principal.Access); "" binds the handle to the chain and key alone
	Chain         Chain    // the creating chain; only a token of the same chain may fetch
	DPoPJKT       string   // the creating token's DPoP key thumbprint, "" when the token is not DPoP-bound
	InputSealed   []byte   // the op input sealed with the keywrap purpose file-handle
	Targets       map[string][]string
	Fingerprint   FileFingerprint
	PolicyVersion int64
	Approval      ApprovalID // the approval the call ran under, if any
	ExpiresAt     time.Time  // at most FileHandleTTL from now, and never past the approval statement's exp
}

// FileHandle is a created handle.
type FileHandle struct {
	ID        FileHandleID
	ExpiresAt time.Time
}

// URL is the handle's path on the gateway.
func (h FileHandle) URL() string { return "/v1/files/" + string(h.ID) }

// FileClaim is one fetch attempt of a handle: what the gateway needs to re-decide the call.
type FileClaim struct {
	Handle        FileHandleID
	Call          CallID
	InputSealed   []byte
	Targets       map[string][]string
	Fingerprint   FileFingerprint
	PolicyVersion int64
	Approval      ApprovalID
	ExpiresAt     time.Time
	Attempt       int // 1-based
	TaintRaised   bool
}

// FileHandles stores handles (file_handles).
type FileHandles interface {
	// Create stores a handle in q's transaction (the call's), so the call entry and its handle commit together.
	Create(ctx context.Context, q *store.Queries, wsp WorkspaceID, spec FileHandleSpec) (FileHandle, error)
	// Claim starts a fetch attempt for p's chain (and its access and jkt, which must equal the stored ones when they are
	// stored). A handle of another access, chain or key, or an unknown one, is not_found; an expired, used-up or
	// exhausted handle (FileHandleMaxAttempts) is file_handle_gone; a handle with an attempt still open (a concurrent fetch) is
	// conflict. Claim counts the attempt and opens it, atomically (a conditional update of file_handles), so at
	// most one attempt is in flight and at most one succeeds. An attempt that is never finished keeps the handle
	// closed until it expires.
	Claim(ctx context.Context, p Principal, id FileHandleID, jkt string) (FileClaim, error)
	// MarkTainted records that the attempt committed its taint (before its first byte), for audit.
	MarkTainted(ctx context.Context, wsp WorkspaceID, id FileHandleID) error
	// Finish ends the open attempt claim.Attempt; any other attempt number, or a handle already delivered, is
	// conflict and changes nothing. FileDelivered uses the handle up.
	Finish(ctx context.Context, wsp WorkspaceID, id FileHandleID, attempt int, outcome FileOutcome) error
	// FinishIn is Finish in the caller's transaction, which records the attempt's entry.
	FinishIn(ctx context.Context, q *store.Queries, wsp WorkspaceID, id FileHandleID, attempt int, outcome FileOutcome) error
}

// FileSniffer decides a file's safe type from the declared type and the first FileSniffBytes bytes (25 Types and
// the allowlist): the sniff wins over the declaration, an unknown or active type is served as
// application/octet-stream, and text-like content (text/*, JSON, XML, CSV) goes through screening.
type FileSniffer interface {
	Class(declared string, head []byte) (safeType string, class FileClass, textLike bool)
}

// FileBudget is the gateway's memory budget for screened text files and inline content: Reserve takes n bytes for
// a file of wsp, or fails with file_too_large, or with rate_limited while wsp has its part (never blocks); release returns
// them and is idempotent.
type FileBudget interface {
	Reserve(wsp WorkspaceID, n int64) (release func(), err error)
}

// FileSource is the file step's bytes as the broker streams them: Read returns them in order (at most
// FileChunk per call), and an early end is an error, never io.EOF. After io.EOF, Trailer holds the broker's
// ExecTrailer values.
type FileSource interface {
	io.Reader
	Trailer() (FileTrailer, bool)
}

// FileTrailer is the broker's account of a completed transfer (tunnel ExecTrailer).
type FileTrailer struct {
	Size   uint64
	SHA256 [32]byte
	Hosts  []string
}

// FileDelivery is one transfer to deliver.
type FileDelivery struct {
	Workspace WorkspaceID
	Session   SessionID // the requester's: before the first byte the taint is committed as for a read under it (RaiseRead)
	Taint     Taint     // the taint the content carries (TaintTracker.Classify of its screening, or the binary floor)
	Name      string    // the sanitised file name for Content-Disposition
	Type      string    // the safe type (FileSniffer)
	Class     FileClass
	TextLike  bool
	Size      int64 // declared, -1 unknown; the bytes must match it when known
	Source    FileSource

	// What screening a text-like file needs. The requester (its session is raised by the screening), the download op
	// (its field map and filter configuration), the metadata step's answer (declared type and author, the source trust
	// of the content), and the handle and call a withheld file is recorded under.
	Principal Principal
	Def       OpDef
	Meta      kit.FileMeta
	Handle    FileHandleID
	Call      CallID
	// Item is the file's itm_ reference (item type <connector>.file), recorded like Handle with the taint the delivery
	// commits (TaintTracker.Record); "" records none. An app names the handle in kelso_taint_from. The reference is never
	// sent: for some services the file's name goes into it, and the name can be one that the filter hides.
	Item Ref
	// Targets are the call's canonical targets, screened with the content as the result's target object so data
	// rules scoped by channel, team or project apply (kit.FileResult.Target).
	Targets map[string][]string
}

// FileSent is what a delivery sent.
type FileSent struct {
	Size        int64
	SHA256      [32]byte
	Transformed bool // a text-like file was screened and sent transformed (Kelso-Transformed: true)
	// Taint is the taint the delivery committed to the session: the screen's level for text, at least
	// FileDelivery.Taint. Empty from a deliverer that commits FileDelivery.Taint only.
	Taint Taint
	// Untrusted says why the content sent is untrusted beyond the session's taint (the Kelso-Untrusted header):
	// "injection" for text the injection screen hit, "unscreened" for binary bytes sent as they are,
	// "sensitive" for either with a sign-in code, link or key that the connection lets through; "" otherwise.
	Untrusted string
	// Withheld: the content was withheld as a whole (a text-like file too large to screen, disguised text the
	// screen would change, a binary file whose printable runs hold a secret) and a marker was sent instead.
	Withheld bool
}

// FileDeliverer streams a transfer to the requester. Both forms commit the taint (TaintTracker.RaiseTo of
// d.Session to d.Taint) before the first byte and send nothing when that fails; text-like content is screened
// first (buffered up to FileScreenMax within the FileBudget). A transfer that ends early or whose digest doesn't
// match is an error: HTTP cuts the stream (no Repr-Digest trailer, no clean end), a blob is dropped.
type FileDeliverer interface {
	// HTTP writes the response of GET /v1/files/{handle}: the 25 Handles headers, the body and the Repr-Digest
	// trailer. It never sets Content-Length (a response with a length loses its trailers on HTTP/1.1): the body is
	// chunked, and a known size goes in the Kelso-File-Size header.
	HTTP(ctx context.Context, w http.ResponseWriter, d FileDelivery) (FileSent, error)
	// Blob reads the transfer into memory for an MCP resources/read, up to max bytes (file_too_large_for_mcp).
	Blob(ctx context.Context, d FileDelivery, max int64) ([]byte, FileSent, error)
}
