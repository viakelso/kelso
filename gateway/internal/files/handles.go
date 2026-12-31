// Package files serves file downloads in the gateway (docs/design/25-files.md): file handles, the handle fetch with its
// full re-decision, the gateway memory budget, the response headers of a handle and the redaction of file secrets in
// the gateway's logs. Content sniffing, screening, taint and delivery are in this package too (sniff.go, deliver.go,
// screen.go, taint.go); the handles reach them through the core ports FileSniffer and FileDeliverer.
//
// A handle is a deferred, re-decided fetch, not a copy (25 Handles): the gateway stores the sealed op input, the
// decision's targets and the metadata step's fingerprint, and nothing of the file. No file byte is ever written to
// Postgres or to disk.
package files

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
)

// TxFunc runs fn in a transaction scoped to a workspace: *store.Store.WithWorkspace.
type TxFunc func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Keys returns a workspace's current key of a purpose (*keys.Manager implements it).
type Keys interface {
	Current(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose) (keys.Key, error)
}

// HandlesConfig wires Handles. Tx, Keys and Wrapper are required.
type HandlesConfig struct {
	Tx      TxFunc
	Keys    Keys               // the file-handle KEK's current version
	Wrapper keywrap.KeyWrapper // wraps and unwraps each handle's data key; the workspace's records decide the version
	Clock   core.Clock
	// Sessions gives a web session's DPoP key (web sessions are identity-side rows). nil: a handle can't be bound to a
	// web session's key, and a DPoP-bound web session gets no handle (fail closed).
	Sessions core.WebSessions
}

// Handles implements core.FileHandles over file_handles, and seals each handle's op input under a
// fresh data key wrapped by the workspace's file-handle KEK (keywrap.PurposeFileHandle).
type Handles struct{ cfg HandlesConfig }

var _ core.FileHandles = (*Handles)(nil)

// NewHandles returns a Handles.
func NewHandles(cfg HandlesConfig) (*Handles, error) {
	if cfg.Tx == nil || cfg.Keys == nil || cfg.Wrapper == nil {
		return nil, errors.New("files: Tx, Keys and Wrapper are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	return &Handles{cfg: cfg}, nil
}

func internal(what string, err error) error {
	return kelso.Wrap(problem.Internal, fmt.Errorf("files: %s: %w", what, err), "")
}

// gone is file_handle_gone (410): used up, expired or out of attempts. It never says which.
func gone() error { return kelso.New(problem.FileHandleGone, "") }

// notFound answers a handle of another access, chain or key like an unknown one.
func notFound() error { return kelso.New(problem.NotFound, "file handle") }

// chainHash is the chain's SHA-256(dCBOR(ids)), computed here rather than trusted from the principal.
func chainHash(c core.Chain) ([]byte, error) {
	if len(c.IDs) == 0 {
		return nil, errors.New("empty chain")
	}
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return grant.ChainHash(out...)
}

// Create implements core.FileHandles. With q nil it runs its own transaction (the op runtime creates a handle
// while the call runs, before the call's entry is written; a handle whose call then fails to log is never
// returned to anyone and expires unused).
func (h *Handles) Create(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, spec core.FileHandleSpec) (core.FileHandle, error) {
	now := h.cfg.Clock.Now()
	switch {
	case !spec.ExpiresAt.After(now), spec.ExpiresAt.After(now.Add(core.FileHandleTTL)):
		return core.FileHandle{}, kelso.New(problem.Internal, "file handle expiry")
	case len(spec.InputSealed) == 0, spec.Call == "":
		return core.FileHandle{}, kelso.New(problem.Internal, "file handle input")
	}
	ch, err := chainHash(spec.Chain)
	if err != nil {
		return core.FileHandle{}, internal("chain", err)
	}
	targets := spec.Targets
	if targets == nil {
		targets = map[string][]string{}
	}
	tb, err := json.Marshal(targets)
	if err != nil {
		return core.FileHandle{}, internal("targets", err)
	}
	fb, err := json.Marshal(spec.Fingerprint)
	if err != nil {
		return core.FileHandle{}, internal("fingerprint", err)
	}
	id := core.FileHandleID(ids.New(ids.PrefixFileHandle))
	p := store.FileHandleInsertParams{WorkspaceID: string(wsp), ID: string(id), CallID: string(spec.Call), ChainHash: ch,
		InputSealed: spec.InputSealed, Targets: tb, Fingerprint: fb, PolicyVersion: clampVersion(spec.PolicyVersion),
		ExpiresAt: spec.ExpiresAt, CreatedAt: now}
	if spec.Access != "" {
		a := string(spec.Access)
		p.AccessFamilyID = &a
	}
	if spec.DPoPJKT != "" {
		p.DpopJkt = &spec.DPoPJKT
	}
	if spec.Approval != "" {
		a := string(spec.Approval)
		p.ApprovalID = &a
	}
	insert := func(q *store.Queries) error {
		if err := q.FileHandleInsert(ctx, p); err != nil {
			return internal("insert", err)
		}
		return nil
	}
	if q != nil {
		err = insert(q)
	} else {
		err = h.cfg.Tx(ctx, wsp, insert)
	}
	if err != nil {
		return core.FileHandle{}, err
	}
	return core.FileHandle{ID: id, ExpiresAt: spec.ExpiresAt}, nil
}

func clampVersion(v int64) int32 {
	if v < 0 || v > 1<<30 {
		return 0
	}
	return int32(v)
}

// Claim implements core.FileHandles. The chain hash and the DPoP key are compared in constant time; a handle of
// another access, chain or key answers not_found like an unknown one, so a handle id leaks nothing to another caller.
// Never the token family or audience itself, so an /mcp token exchanged in the same access fetches it too. The access
// alone isn't enough: agents lent by one sign-in share it. A handle created by a token that isn't DPoP-bound stores no
// key: any token of its access and chain may fetch it, as 25 Handles allows (the 128-bit id is useless without one).
func (h *Handles) Claim(ctx context.Context, p core.Principal, id core.FileHandleID, jkt string) (core.FileClaim, error) {
	if ids.Check(ids.PrefixFileHandle, string(id)) != nil {
		return core.FileClaim{}, notFound()
	}
	wsp := p.Workspace
	want, err := chainHash(p.Chain)
	if err != nil {
		return core.FileClaim{}, notFound()
	}
	now := h.cfg.Clock.Now()
	var out core.FileClaim
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.FileHandleLock(ctx, string(wsp), string(id))
		if err != nil {
			return internal("lock", err)
		}
		if len(rows) != 1 {
			return notFound()
		}
		r := rows[0]
		stored := ""
		if r.DpopJkt != nil {
			stored = *r.DpopJkt
		}
		sameChain := subtle.ConstantTimeCompare(r.ChainHash, want) == 1
		sameKey := stored == "" || subtle.ConstantTimeCompare([]byte(stored), []byte(jkt)) == 1
		sameAccess := r.AccessFamilyID == nil || *r.AccessFamilyID == string(p.Access)
		if !sameAccess || !sameChain || !sameKey {
			return notFound()
		}
		if r.FinishedAt != nil || !now.Before(r.ExpiresAt) || r.Attempts >= core.FileHandleMaxAttempts {
			return gone()
		}
		if r.OpenAttempt != nil {
			// Another fetch of this handle is in flight (one attempt at a time; an attempt never finished keeps
			// the handle closed until it expires).
			return kelso.New(problem.Conflict, "a fetch of this handle is in progress")
		}
		n, err := q.FileHandleCountAttempt(ctx, string(wsp), string(id), now)
		if err != nil {
			return internal("count attempt", err)
		}
		if n != 1 {
			return kelso.New(problem.Conflict, "a fetch of this handle is in progress")
		}
		var targets map[string][]string
		if err := json.Unmarshal(r.Targets, &targets); err != nil {
			return internal("targets", err)
		}
		var fp core.FileFingerprint
		if err := json.Unmarshal(r.Fingerprint, &fp); err != nil {
			return internal("fingerprint", err)
		}
		out = core.FileClaim{Handle: id, Call: core.CallID(r.CallID), InputSealed: bytes.Clone(r.InputSealed),
			Targets: targets, Fingerprint: fp, PolicyVersion: int64(r.PolicyVersion), ExpiresAt: r.ExpiresAt,
			Attempt: int(r.Attempts) + 1, TaintRaised: r.TaintRaised}
		if r.ApprovalID != nil {
			out.Approval = core.ApprovalID(*r.ApprovalID)
		}
		return nil
	})
	if err != nil {
		return core.FileClaim{}, err
	}
	return out, nil
}

// MarkTainted implements core.FileHandles.
func (h *Handles) MarkTainted(ctx context.Context, wsp core.WorkspaceID, id core.FileHandleID) error {
	return h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.FileHandleMarkTainted(ctx, string(wsp), string(id))
		if err != nil {
			return internal("mark tainted", err)
		}
		if n != 1 {
			return notFound()
		}
		return nil
	})
}

// Finish implements core.FileHandles: it ends the open attempt numbered attempt; delivered uses the handle up. Any
// other attempt, or a handle already delivered, is conflict and changes nothing.
func (h *Handles) Finish(ctx context.Context, wsp core.WorkspaceID, id core.FileHandleID, attempt int, outcome core.FileOutcome) error {
	return h.cfg.Tx(ctx, wsp, func(q *store.Queries) error { return h.FinishIn(ctx, q, wsp, id, attempt, outcome) })
}

// FinishIn implements core.FileHandles: Finish in the caller's transaction.
func (h *Handles) FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.FileHandleID, attempt int, outcome core.FileOutcome) error {
	switch outcome {
	case core.FileDelivered, core.FileRefused, core.FileFailed:
	default:
		return kelso.New(problem.Internal, "file outcome")
	}
	if attempt < 1 || attempt > core.FileHandleMaxAttempts {
		return kelso.New(problem.Conflict, "not the open attempt")
	}
	o := string(outcome)
	n, err := q.FileHandleFinish(ctx, store.FileHandleFinishParams{Outcome: &o, Now: h.cfg.Clock.Now(),
		WorkspaceID: string(wsp), ID: string(id), Attempt: int16(attempt)})
	if err != nil {
		return internal("finish", err)
	}
	if n != 1 {
		return kelso.New(problem.Conflict, "not the open attempt")
	}
	return nil
}

// Sweep deletes the workspace's handles past their expiry and returns how many. The gateway runs it periodically.
func (h *Handles) Sweep(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n, err = q.FileHandleSweep(ctx, string(wsp), h.cfg.Clock.Now())
		return err
	})
	return n, err
}

// sealed is the stored form of a sealed input: the ciphertext, the wrapped data key and the KEK version.
type sealed struct {
	KRef string `json:"k"`
	WDEK []byte `json:"w"`
	CT   []byte `json:"c"`
}

// sealAAD binds a sealed input to its workspace and call under the file-handle purpose: a ciphertext copied to a
// handle of another call or workspace fails to open.
func sealAAD(wsp core.WorkspaceID, call core.CallID) []byte {
	return aead.Frame(string(keywrap.PurposeFileHandle), string(wsp), "file_handles", string(call), "input_sealed", "1")
}

// errSealed is the internal cause when a sealed input doesn't open; it never says why.
var errSealed = errors.New("files: sealed input does not open")

// Seal encrypts plaintext (a handle's op input) under a fresh data key wrapped by the workspace's current
// file-handle KEK, bound to the workspace and the call.
func (h *Handles) Seal(ctx context.Context, wsp core.WorkspaceID, call core.CallID, plaintext []byte) ([]byte, error) {
	k, err := h.cfg.Keys.Current(ctx, wsp, keywrap.PurposeFileHandle)
	if err != nil {
		return nil, internal("file-handle key", err)
	}
	aad := sealAAD(wsp, call)
	dek := make([]byte, aead.KeySize)
	defer clear(dek)
	_, _ = rand.Read(dek) // crypto/rand.Read never fails (Go 1.24+)
	wk, err := h.cfg.Wrapper.Wrap(ctx, k.Ref, dek, aad)
	if err != nil {
		return nil, internal("wrap", err)
	}
	if wk.Ref != k.Ref {
		return nil, internal("wrap", keys.ErrBackend)
	}
	ct, err := aead.SealWithKey(dek, plaintext, aad)
	if err != nil {
		return nil, internal("seal", err)
	}
	b, err := json.Marshal(sealed{KRef: keys.FormatRef(k.Ref), WDEK: wk.Ciphertext, CT: ct})
	if err != nil {
		return nil, internal("seal", err)
	}
	return b, nil
}

// Open reverses Seal. The KEK version must name this workspace and the file-handle purpose and still be active or
// retiring. Any failure is internal, naming no material.
func (h *Handles) Open(ctx context.Context, wsp core.WorkspaceID, call core.CallID, b []byte) ([]byte, error) {
	var s sealed
	if err := json.Unmarshal(b, &s); err != nil || len(s.CT) == 0 || len(s.WDEK) == 0 {
		return nil, internal("open", errSealed)
	}
	var ref keywrap.KeyRef
	err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		ref, err = usableRef(ctx, q, wsp, s.KRef)
		return err
	})
	if err != nil {
		return nil, internal("open", errors.Join(errSealed, err))
	}
	aad := sealAAD(wsp, call)
	dek, err := h.cfg.Wrapper.Unwrap(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: s.WDEK}, aad)
	if err != nil || len(dek) != aead.KeySize {
		clear(dek)
		return nil, internal("open", errSealed)
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, s.CT, aad)
	if err != nil {
		return nil, internal("open", errSealed)
	}
	return pt, nil
}

// usableRef parses a stored KEK reference: this workspace, the file-handle purpose, a version the records still
// allow (active or retiring).
func usableRef(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, kref string) (keywrap.KeyRef, error) {
	ref, err := keys.ParseRef(kref)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != keywrap.PurposeFileHandle || ref.Version == 0 ||
		ref.Version > 1<<30 {
		return keywrap.KeyRef{}, keys.ErrForeignRef
	}
	row, err := q.GetWorkspaceKeyVersion(ctx, string(wsp), string(keywrap.PurposeFileHandle), int32(ref.Version))
	if store.IsNotFound(err) {
		return keywrap.KeyRef{}, keys.ErrKeyUnusable
	}
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if st := keys.Status(row.Status); (st != keys.StatusActive && st != keys.StatusRetiring) || row.KeyRef != kref {
		return keywrap.KeyRef{}, keys.ErrKeyUnusable
	}
	return ref, nil
}

// JKT returns the DPoP key thumbprint a principal's requests are bound to: its token family's key, or its web
// session's; "" when it is not DPoP-bound.
func (h *Handles) JKT(ctx context.Context, p core.Principal) (string, error) {
	if !p.DPoP {
		return "", nil
	}
	var jkt string
	switch {
	case p.Family != "":
		err := h.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
			rows, err := q.FileFamilyJKT(ctx, string(p.Workspace), string(p.Family))
			if err != nil {
				return internal("dpop key", err)
			}
			if len(rows) == 1 && rows[0] != nil {
				jkt = *rows[0]
			}
			return nil
		})
		if err != nil {
			return "", err
		}
	case p.WebSession != "" && h.cfg.Sessions != nil:
		ws, err := h.cfg.Sessions.WebSession(ctx, p.Workspace, p.WebSession)
		if err != nil && kelso.CodeOf(err) != problem.NotFound {
			return "", internal("dpop key", err)
		}
		jkt = ws.DPoPJKT
	}
	if jkt == "" {
		// DPoP-bound, yet no key on record: fail closed rather than bind the handle to no key.
		return "", kelso.New(problem.Internal, "dpop key")
	}
	return jkt, nil
}
