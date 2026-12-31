package fakes

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Fakes of the file download ports (core/ports_files.go). FileDeliverer models the contract the handle tests rely on:
// the taint is committed before the first byte, no byte is written before the commit, and a failed commit fails the
// delivery with nothing written.

var (
	_ core.FileHandles   = (*FileHandles)(nil)
	_ core.FileSniffer   = FileSniffer{}
	_ core.FileBudget    = (*FileBudget)(nil)
	_ core.FileDeliverer = (*FileDeliverer)(nil)
)

// FileHandles is an in-memory core.FileHandles.
type FileHandles struct {
	Clock core.Clock

	mu      sync.Mutex
	handles map[core.FileHandleID]*fakeHandle
}

type fakeHandle struct {
	wsp      core.WorkspaceID
	spec     core.FileHandleSpec
	attempts int
	open     int // the attempt in flight, 0 when none
	used     bool
	tainted  bool
	outcomes []core.FileOutcome
}

// Create implements core.FileHandles.
func (f *FileHandles) Create(_ context.Context, _ *store.Queries, wsp core.WorkspaceID, spec core.FileHandleSpec) (core.FileHandle, error) {
	n := now(f.Clock)
	if !spec.ExpiresAt.After(n) || spec.ExpiresAt.After(n.Add(core.FileHandleTTL)) || len(spec.Chain.IDs) == 0 {
		return core.FileHandle{}, kelso.New(problem.Internal, "")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handles == nil {
		f.handles = map[core.FileHandleID]*fakeHandle{}
	}
	id := core.FileHandleID(ids.New(ids.PrefixFileHandle))
	spec.InputSealed = slices.Clone(spec.InputSealed)
	f.handles[id] = &fakeHandle{wsp: wsp, spec: spec}
	return core.FileHandle{ID: id, ExpiresAt: spec.ExpiresAt}, nil
}

func sameChain(a, b core.Chain) bool { return slices.Equal(a.IDs, b.IDs) && a.Hash == b.Hash }

func (f *FileHandles) get(wsp core.WorkspaceID, id core.FileHandleID) (*fakeHandle, error) {
	h, ok := f.handles[id]
	if !ok || h.wsp != wsp {
		return nil, notFound()
	}
	return h, nil
}

// Claim implements core.FileHandles.
func (f *FileHandles) Claim(_ context.Context, p core.Principal, id core.FileHandleID, jkt string) (core.FileClaim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, err := f.get(p.Workspace, id)
	if err != nil {
		return core.FileClaim{}, err
	}
	if !sameChain(h.spec.Chain, p.Chain) || h.spec.Access != "" && h.spec.Access != p.Access ||
		h.spec.DPoPJKT != "" && h.spec.DPoPJKT != jkt {
		return core.FileClaim{}, notFound()
	}
	if h.used || h.attempts >= core.FileHandleMaxAttempts || !now(f.Clock).Before(h.spec.ExpiresAt) {
		return core.FileClaim{}, kelso.New(problem.FileHandleGone, "")
	}
	if h.open != 0 {
		return core.FileClaim{}, kelso.New(problem.Conflict, "another fetch of this handle is in progress")
	}
	h.attempts++
	h.open = h.attempts
	s := h.spec
	return core.FileClaim{Handle: id, Call: s.Call, InputSealed: slices.Clone(s.InputSealed), Targets: s.Targets,
		Fingerprint: s.Fingerprint, PolicyVersion: s.PolicyVersion, Approval: s.Approval, ExpiresAt: s.ExpiresAt,
		Attempt: h.attempts, TaintRaised: h.tainted}, nil
}

// MarkTainted implements core.FileHandles.
func (f *FileHandles) MarkTainted(_ context.Context, wsp core.WorkspaceID, id core.FileHandleID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, err := f.get(wsp, id)
	if err != nil {
		return err
	}
	h.tainted = true
	return nil
}

// FinishIn implements core.FileHandles. The fake has no transaction: the end counts at once.
func (f *FileHandles) FinishIn(ctx context.Context, _ *store.Queries, wsp core.WorkspaceID, id core.FileHandleID, attempt int, outcome core.FileOutcome) error {
	return f.Finish(ctx, wsp, id, attempt, outcome)
}

// Finish implements core.FileHandles.
func (f *FileHandles) Finish(_ context.Context, wsp core.WorkspaceID, id core.FileHandleID, attempt int, outcome core.FileOutcome) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, err := f.get(wsp, id)
	if err != nil {
		return err
	}
	if h.used || attempt == 0 || attempt != h.open {
		return kelso.New(problem.Conflict, "")
	}
	h.open = 0
	h.outcomes = append(h.outcomes, outcome)
	if outcome == core.FileDelivered {
		h.used = true
	}
	return nil
}

// Outcomes returns the outcomes Finish recorded for a handle, in order.
func (f *FileHandles) Outcomes(id core.FileHandleID) []core.FileOutcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h, ok := f.handles[id]; ok {
		return slices.Clone(h.outcomes)
	}
	return nil
}

// FileSniffer is a small core.FileSniffer: the sniff (net/http's) wins over the declaration when it finds a
// specific type; text-like types are text/*, JSON, XML and CSV; active types (HTML, SVG, JavaScript, or a head
// that holds such markup under any declaration) and unknown ones are served as application/octet-stream.
type FileSniffer struct{}

// Class implements core.FileSniffer.
func (FileSniffer) Class(declared string, head []byte) (string, core.FileClass, bool) {
	t := ""
	if mt, _, err := mime.ParseMediaType(declared); err == nil {
		t = mt
	}
	if len(head) > 0 {
		sniffed, _, _ := mime.ParseMediaType(http.DetectContentType(head))
		if sniffed != "application/octet-stream" && (sniffed != "text/plain" || t == "") {
			t = sniffed
		} else if sniffed == "application/octet-stream" && strings.HasPrefix(t, "text/") {
			t = "" // binary bytes under a text declaration are not text
		}
	}
	lower := strings.ToLower(string(head))
	active := strings.Contains(lower, "<svg") || strings.Contains(lower, "<script") || strings.Contains(lower, "<html")
	switch {
	case active, t == "text/html", t == "image/svg+xml", strings.Contains(t, "javascript"), t == "":
		return "application/octet-stream", core.FileClassBinary, false
	case strings.HasPrefix(t, "text/"), t == "application/json", t == "application/xml", strings.HasSuffix(t, "+json"),
		strings.HasSuffix(t, "+xml"):
		return t, core.FileClassText, true
	}
	return t, core.FileClassBinary, false
}

// FileBudget is a core.FileBudget of Limit bytes.
type FileBudget struct {
	Limit int64

	mu   sync.Mutex
	used int64
}

// Reserve implements core.FileBudget.
func (b *FileBudget) Reserve(_ core.WorkspaceID, n int64) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || b.used+n > b.Limit {
		return nil, kelso.New(problem.FileTooLarge, "")
	}
	b.used += n
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.used -= n
			b.mu.Unlock()
		})
	}, nil
}

// Used is the bytes reserved now.
func (b *FileBudget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// ErrWriteBeforeCommit is the fake's refusal of a byte written before the taint commit. A real deliverer never
// gets there; the fake makes the ordering observable.
var ErrWriteBeforeCommit = errors.New("fakes: file byte written before the taint commit")

// ErrFileCut: the transfer ended early, its size differs from the declared one, or its digest from the broker's.
var ErrFileCut = errors.New("fakes: file transfer cut or altered")

// FileDeliverer is a core.FileDeliverer that streams without screening. It commits the taint through Taints
// (TaintTracker.RaiseTo) or, when set, Commit; it records every step in Log ("commit <session> <taint>",
// "commit-failed", "write <n>", "trailer", "cut") and refuses (ErrWriteBeforeCommit) any write before a successful
// commit.
type FileDeliverer struct {
	Taints core.TaintTracker
	Commit func(ctx context.Context, wsp core.WorkspaceID, session core.SessionID, t core.Taint) error

	mu  sync.Mutex
	Log []string
}

func (f *FileDeliverer) log(s string) {
	f.mu.Lock()
	f.Log = append(f.Log, s)
	f.mu.Unlock()
}

// Steps returns a copy of Log.
func (f *FileDeliverer) Steps() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Log)
}

func (f *FileDeliverer) commit(ctx context.Context, d core.FileDelivery) error {
	var err error
	switch {
	case f.Commit != nil:
		err = f.Commit(ctx, d.Workspace, d.Session, d.Taint)
	case f.Taints != nil:
		err = f.Taints.RaiseRead(ctx, d.Principal, d.Session, d.Taint)
	}
	if err != nil {
		f.log("commit-failed")
		return err
	}
	f.log("commit " + string(d.Session) + " " + string(d.Taint))
	return nil
}

// guard is the byte sink of one delivery: it refuses bytes until committed.
type guard struct {
	f         *FileDeliverer
	w         io.Writer
	committed bool
}

func (g *guard) Write(p []byte) (int, error) {
	if !g.committed {
		g.f.log("write-refused")
		return 0, ErrWriteBeforeCommit
	}
	g.f.log("write " + strconv.Itoa(len(p)))
	return g.w.Write(p)
}

// stream copies d.Source to g in FileChunk pieces and checks the size and the broker's trailer.
func (f *FileDeliverer) stream(g *guard, d core.FileDelivery) (core.FileSent, error) {
	h := sha256.New()
	buf := make([]byte, core.FileChunk)
	var n int64
	for {
		k, err := d.Source.Read(buf)
		if k > 0 {
			if _, werr := g.Write(buf[:k]); werr != nil {
				return core.FileSent{}, werr
			}
			h.Write(buf[:k])
			n += int64(k)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			f.log("cut")
			return core.FileSent{}, err
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	tr, ok := d.Source.Trailer()
	if !ok || tr.SHA256 != sum || tr.Size != uint64(n) || d.Size >= 0 && d.Size != n {
		f.log("cut")
		return core.FileSent{}, ErrFileCut
	}
	return core.FileSent{Size: n, SHA256: sum}, nil
}

// HTTP implements core.FileDeliverer: the 25 Handles headers, the body (chunked, never with Content-Length) and the
// Repr-Digest trailer. A failed commit writes nothing (not even a header). A cut after the header only returns an
// error: under net/http the chunked body then ends cleanly, without the trailer, so this fake can't show the reset the
// contract asks for. The real deliverer must abort the handler (panic(http.ErrAbortHandler)) so the client sees a
// broken body, not a clean end.
func (f *FileDeliverer) HTTP(ctx context.Context, w http.ResponseWriter, d core.FileDelivery) (core.FileSent, error) {
	g := &guard{f: f, w: w}
	if d.Source == nil {
		return core.FileSent{}, kelso.New(problem.Internal, "")
	}
	if err := f.commit(ctx, d); err != nil {
		return core.FileSent{}, err
	}
	g.committed = true
	hd := w.Header()
	hd.Set("Content-Type", d.Type)
	hd.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(d.Name))
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Trailer", "Repr-Digest")
	// No Content-Length with a trailer: net/http drops trailers from a response with a length, so the body goes chunked
	// and the known size goes in Kelso-File-Size, which the CLI checks the bytes against.
	if d.Size >= 0 {
		hd.Set("Kelso-File-Size", strconv.FormatInt(d.Size, 10))
	}
	w.WriteHeader(http.StatusOK)
	out, err := f.stream(g, d)
	if err != nil {
		return core.FileSent{}, err
	}
	hd.Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(out.SHA256[:])+":")
	f.log("trailer")
	return out, nil
}

// Blob implements core.FileDeliverer.
func (f *FileDeliverer) Blob(ctx context.Context, d core.FileDelivery, max int64) ([]byte, core.FileSent, error) {
	if d.Source == nil {
		return nil, core.FileSent{}, kelso.New(problem.Internal, "")
	}
	if d.Size > max {
		return nil, core.FileSent{}, kelso.New(problem.FileTooLargeForMCP, "")
	}
	if err := f.commit(ctx, d); err != nil {
		return nil, core.FileSent{}, err
	}
	var b capped
	b.max = max
	g := &guard{f: f, w: &b, committed: true}
	out, err := f.stream(g, d)
	if err != nil {
		return nil, core.FileSent{}, err
	}
	return b.buf, out, nil
}

type capped struct {
	buf []byte
	max int64
}

func (c *capped) Write(p []byte) (int, error) {
	if int64(len(c.buf)+len(p)) > c.max {
		return 0, kelso.New(problem.FileTooLargeForMCP, "")
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

// FileSource is a core.FileSource over fixed bytes. Cut ends the stream early with an error after that many bytes
// (when ≥ 0); Trail overrides the trailer.
type FileSource struct {
	Data  []byte
	Cut   int
	Trail *core.FileTrailer

	off int
}

// NewFileSource returns a source that delivers data completely, with a matching trailer.
func NewFileSource(data []byte) *FileSource { return &FileSource{Data: data, Cut: -1} }

// ErrBrokerCut is the error a cut FileSource returns.
var ErrBrokerCut = errors.New("fakes: broker ended the transfer early")

// Read implements io.Reader.
func (s *FileSource) Read(p []byte) (int, error) {
	end := len(s.Data)
	if s.Cut >= 0 && s.Cut < end {
		end = s.Cut
	}
	if s.off >= end {
		if end < len(s.Data) {
			return 0, ErrBrokerCut
		}
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), core.FileChunk)], s.Data[s.off:end])
	s.off += n
	return n, nil
}

// Trailer implements core.FileSource.
func (s *FileSource) Trailer() (core.FileTrailer, bool) {
	if s.Trail != nil {
		return *s.Trail, true
	}
	if s.Cut >= 0 && s.Cut < len(s.Data) || s.off < len(s.Data) {
		return core.FileTrailer{}, false
	}
	return core.FileTrailer{Size: uint64(len(s.Data)), SHA256: sha256.Sum256(s.Data)}, true
}
