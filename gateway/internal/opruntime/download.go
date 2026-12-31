package opruntime

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// File downloads in the op runtime (docs/design/25-files.md).
//
// A download op's code runs its metadata step as declared reads (kit.Read or kit.ReadOp of the read ops it lists in
// reads: purpose lookup in Describe, check in Run, each decided by policy as the requester's own read and sent under
// its own grant), checks the binding (kit.ErrNotInTarget, file_not_in_target) and calls kit.Download with the
// request of its file: true route and the metadata. The runtime's Ctx implements kit.Downloader:
//
//   - deliver metadata (the default) sends nothing more;
//   - deliver handle stores a handle (Files.Handles): the sealed call (connection, op, input, the file route's
//     bound parameters), the decision's targets and the metadata's fingerprint, for FileHandleTTL and never past
//     the approval statement's exp; no byte is fetched;
//   - deliver inline is decided from the declared type and size before any byte: a declared text type up to
//     FileInlineMax is fetched now, within the memory budget, and returned as content.text for the pipeline to
//     screen; anything else, or a sniff that shows binary, falls back to a handle and says why;
//   - a handle fetch (WithFetch, from the files service) runs the call again: the metadata step is sent again, the
//     fingerprint and the bound file route parameters must be what the handle (or its approval) saw (file_changed),
//     and the file step's stream is handed to the fetch to deliver.
//
// The file step is a grant with xfer (download_steps.go). Download ops stay hidden unless the connection's broker
// speaks the file protocol and every gateway instance speaks the file protocol (Files.Gate: broker_upgrade_needed).
// Without Config.Files the runtime answers deliver metadata only.

// DownloadGate decides whether file steps may go to a broker now (*files.Gate).
type DownloadGate interface {
	DownloadsReady(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) error
}

// HandleStore stores handles and seals their input (*files.Handles).
type HandleStore interface {
	Create(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, spec core.FileHandleSpec) (core.FileHandle, error)
	Seal(ctx context.Context, wsp core.WorkspaceID, call core.CallID, plaintext []byte) ([]byte, error)
	// JKT is the DPoP key a principal's requests are bound to ("" when not DPoP-bound).
	JKT(ctx context.Context, p core.Principal) (string, error)
}

// FileApproval is what an approval says for its file steps now.
type FileApproval struct {
	// Usable: the approval is executing or executed and its newest consumed statement is unexpired with grants left.
	Usable bool
	DH     []byte
	Bind   map[string]string
	Broker core.BrokerID // the statement's brk: every file step goes there
	Exp    time.Time     // the statement's exp: a handle never outlives it
}

// FileApprovals reads an approval for file steps and counts their grants against its statement's n
// (*files.Approvals). UseFileGrant fails with approval_closed when none is left or the statement expired.
type FileApprovals interface {
	FileApproval(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (FileApproval, error)
	UseFileGrant(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) error
}

// FileStream is a streamed file step as the tunnel hands it back (*tunnelhub.Stream).
type FileStream interface {
	core.FileSource
	Result() *brokerv1.ExecResult
	End() *brokerv1.ExecTrailer
	Close()
}

// StreamRouter executes file steps (*tunnelhub.Hub, through StreamRouterFunc).
type StreamRouter interface {
	ExecuteStream(ctx context.Context, req core.ExecRequest) (FileStream, error)
}

// StreamRouterFunc adapts a function to StreamRouter.
type StreamRouterFunc func(ctx context.Context, req core.ExecRequest) (FileStream, error)

// ExecuteStream implements StreamRouter.
func (f StreamRouterFunc) ExecuteStream(ctx context.Context, req core.ExecRequest) (FileStream, error) {
	return f(ctx, req)
}

// Files wires file downloads into the runtime. Every field is required.
type Files struct {
	Gate      DownloadGate
	Handles   HandleStore
	Approvals FileApprovals
	Streams   StreamRouter
	Sniffer   core.FileSniffer
	Budget    core.FileBudget
	Namer     audit.FileNamer // digests file names for the file entries
	// Policy applies the connection's files section inside the file step: max_bytes caps every transfer, whether or not
	// the metadata gives a size, and an inline delivery passes the allowlist after the sniff. The gateway wires it
	// (files.RuntimePolicy); nil leaves the manifest's cap and the inline text check.
	Policy FilePolicy
}

// FilePolicy is the files section as the file step applies it (25 Policy).
type FilePolicy interface {
	// MaxBytes is files.max_bytes in force on the connection; 0 when none is set.
	MaxBytes(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (int64, error)
	// CheckInline applies the allowlist after the sniff to an inline delivery's head; file_type_refused refuses.
	CheckInline(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, declared string, head []byte) error
	// CheckBinary decides what a raw response's body that isn't UTF-8 text becomes, as the files tier decides a
	// file's: a body that decodes as text under the sniff (a byte order mark, text after a binary magic) is text,
	// returned decoded (isText) to be screened as text; any other body may go to the caller inline only under the
	// allowlist after the sniff, files.max_bytes and files.binary allow (nobody can be asked once the body is here),
	// and only when its printable runs hold no secret, one-time code or auth link. file_type_refused,
	// file_too_large or withheld_by_filter refuses.
	CheckBinary(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, declared string, body []byte) (text string, isText bool, err error)
}

func (f *Files) complete() bool {
	return f != nil && f.Gate != nil && f.Handles != nil && f.Approvals != nil && f.Streams != nil &&
		f.Sniffer != nil && f.Budget != nil
}

// HandleInput is what a handle seals: the call as a fetch runs it again, and the file route's bound path
// parameters when the handle was made.
type HandleInput struct {
	Connection core.ConnectionID `json:"con"`
	Op         string            `json:"op"`
	Version    int               `json:"v"`
	Input      json.RawMessage   `json:"input"`
	Bind       map[string]string `json:"bind,omitempty"`
}

// FetchState carries a handle fetch into Run (WithFetch): what the handle saw, and the transfer Run hands back.
type FetchState struct {
	Handle      core.FileHandleID
	Attempt     int
	Fingerprint core.FileFingerprint
	// Bind is what the file route's bound path parameters must be: the approval's bind when the handle carries an
	// approval, else the handle's own.
	Bind map[string]string

	// Set by Run: the metadata the fetch's metadata step read, and the file step's transfer, which the caller
	// delivers and closes.
	Meta     kit.FileMeta
	Binding  string
	Transfer *Transfer
}

type fetchKey struct{}

// WithFetch marks ctx as a handle fetch: Run's kit.Download then runs the file step and leaves its transfer in fs.
func WithFetch(ctx context.Context, fs *FetchState) context.Context {
	return context.WithValue(ctx, fetchKey{}, fs)
}

func fetchOf(ctx context.Context) *FetchState {
	fs, _ := ctx.Value(fetchKey{}).(*FetchState)
	return fs
}

// IsDownloadOp reports whether a resolved op is a download op (the files service hides and gates these).
func (r *Runtime) IsDownloadOp(ctx context.Context, wsp core.WorkspaceID, def core.OpDef) bool {
	_, e, err := r.entry(ctx, wsp, def)
	return err == nil && manifest.IsDownload(e.Op)
}

// downloadGate refuses a download op while downloads can't run on the connection's broker (Files.Gate:
// broker_upgrade_needed). Without Config.Files it lets the op through: it then answers deliver metadata only.
func (r *Runtime) downloadGate(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op manifest.Op, brk core.BrokerID) error {
	if !manifest.IsDownload(op) || r.cfg.Files == nil {
		return nil
	}
	if !r.cfg.Files.complete() {
		return kelso.New(problem.BrokerUpgradeNeeded, "file downloads are not enabled on this gateway")
	}
	if brk == "" {
		var err error
		if brk, err = r.cfg.Router.Pick(ctx, wsp, con); err != nil {
			return err
		}
	}
	return r.cfg.Files.Gate.DownloadsReady(ctx, wsp, brk)
}

// describeGate is Describe's download gate: a call that delivers metadata sends no file step and passes; any other
// deliver mode needs downloads ready (downloadGate). A malformed deliver field is left to Run's own validation.
func (r *Runtime) describeGate(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op manifest.Op, input json.RawMessage) error {
	if !manifest.IsDownload(op) {
		return nil
	}
	if mode, err := deliverOf(input); err == nil && mode == kit.DeliverMetadata {
		return nil
	}
	return r.downloadGate(ctx, wsp, con, op, "")
}

// deliverOf reads the common input field deliver.
func deliverOf(input json.RawMessage) (string, error) {
	var in struct {
		Deliver string `json:"deliver"`
	}
	if len(input) > 0 {
		if err := json.Unmarshal(input, &in); err != nil {
			return "", kelso.New(problem.InvalidInput, "body")
		}
	}
	if !kit.ValidDeliver(in.Deliver) {
		return "", kelso.New(problem.InvalidInput, "deliver: must be metadata, inline or handle")
	}
	return (kit.DeliverField{Deliver: in.Deliver}).Mode(), nil
}

// boundParams are the values of the op's bind fields among a request's path parameters.
func boundParams(bind []string, params map[string]string) map[string]string {
	out := map[string]string{}
	for _, b := range bind {
		if v, ok := params[b]; ok {
			out[b] = v
		}
	}
	return out
}

var _ kit.Downloader = (*runCtx)(nil)

// Download implements kit.Downloader for the Ctx of Run (see the package comment above).
func (c *runCtx) Download(req *kit.Request, meta kit.FileMeta) (*kit.Delivery, error) {
	if !manifest.IsDownload(c.op) {
		return nil, kelso.New(problem.Internal, "kit.Download outside a download op")
	}
	if req == nil {
		return nil, kelso.New(problem.Internal, "kit.Download without a request")
	}
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	fr, err := c.prepareFile(req)
	if err != nil {
		return nil, err
	}
	return c.download(fr, meta, boundParams(c.op.Bind, req.PathParams))
}

// download delivers a prepared file step as the call's deliver field asks (Download, MailDownload).
func (c *runCtx) download(fr *fileRequest, meta kit.FileMeta, bind map[string]string) (*kit.Delivery, error) {
	if fs := fetchOf(c); fs != nil {
		return c.fetchStep(fs, fr, meta, bind)
	}
	mode, err := deliverOf(c.call.Input)
	if err != nil {
		return nil, err
	}
	res := kit.FileResult{File: meta.Info(), Content: kit.FileContent{Deliver: kit.DeliverMetadata},
		Target: fileTarget(c.call.Descriptor.Targets)} // download_describe.go
	c.noteFile(func(f *audit.FileFacts) {
		*f = audit.FileFacts{Deliver: mode, Name: meta.Name, TypeDeclared: kit.NormalizeMediaType(meta.Type),
			Class: c.declaredClass(meta), Size: meta.Size, Binding: c.op.File.Binding}
	})
	if mode == kit.DeliverMetadata {
		return &kit.Delivery{Result: res}, nil
	}
	if c.rt.cfg.Files == nil {
		return nil, kelso.New(problem.BrokerUpgradeNeeded, "file downloads are not enabled on this gateway")
	}
	if err := c.rt.downloadGate(c, c.call.Descriptor.Workspace, c.call.Descriptor.Connection.ID, c.op, c.broker); err != nil {
		return nil, err
	}
	if mode == kit.DeliverInline {
		return c.inline(fr, meta, bind, res)
	}
	content, err := c.createHandle(meta, bind, "")
	if err != nil {
		return nil, err
	}
	res.Content = content
	return &kit.Delivery{Result: res}, nil
}

// createHandle stores a handle for this call and returns the content object naming it. fallback says why an
// inline request got a handle instead.
func (c *runCtx) createHandle(meta kit.FileMeta, bind map[string]string, fallback string) (kit.FileContent, error) {
	f := c.rt.cfg.Files
	d := c.call.Descriptor
	wsp := d.Workspace
	now := c.rt.cfg.Clock.Now()
	var stExp time.Time
	if c.call.Approval != "" {
		a, err := f.Approvals.FileApproval(c, wsp, c.call.Approval)
		if err != nil {
			return kit.FileContent{}, err
		}
		if !a.Usable || !a.Exp.After(now) {
			return kit.FileContent{}, kelso.New(problem.ApprovalClosed, "the approval has expired")
		}
		stExp = a.Exp
	}
	in := HandleInput{Connection: d.Connection.ID, Op: d.Op.ID, Version: d.Op.Version, Input: c.call.Input,
		Bind: bind}
	pt, err := json.Marshal(in)
	if err != nil {
		return kit.FileContent{}, kelso.Wrap(problem.Internal, err, "handle input")
	}
	defer clear(pt)
	sealed, err := f.Handles.Seal(c, wsp, c.call.Call, pt)
	if err != nil {
		return kit.FileContent{}, err
	}
	jkt, err := f.Handles.JKT(c, d.Principal)
	if err != nil {
		return kit.FileContent{}, err
	}
	exp := now.Add(core.FileHandleTTL)
	if !stExp.IsZero() && stExp.Before(exp) {
		exp = stExp
	}
	fp := meta.Fingerprint()
	h, err := f.Handles.Create(c, nil, wsp, core.FileHandleSpec{Call: c.call.Call, Access: d.Principal.Access,
		Chain: d.Principal.Chain, DPoPJKT: jkt, InputSealed: sealed, Targets: maps.Clone(d.Targets),
		Fingerprint: core.FileFingerprint{Size: fp.Size, Type: fp.Type, Version: fp.Version},
		Approval:    c.call.Approval, ExpiresAt: exp})
	if err != nil {
		return kit.FileContent{}, err
	}
	if c.rt.cfg.Audit != nil {
		e := audit.FileHandleCreated(wsp, c.call.Call, h.ID, h.ExpiresAt, now)
		e = audit.WithCaller(e, d.Principal, d.Connection.ID, manifest.OpRef(c.op))
		// The handle is stored: logged though the caller went.
		if err := audit.Step(c, e.Workspace, e.Kind, func(ctx context.Context) error { return c.rt.cfg.Audit(ctx, e) }); err != nil {
			return kit.FileContent{}, &kelso.Error{Code: problem.Internal, Call: string(c.call.Call), Err: err}
		}
	}
	class := kit.ClassBinary
	if t := declaredType(meta); t != "" {
		if _, cl, _ := f.Sniffer.Class(t, nil); cl == core.FileClassText {
			class = kit.ClassText
		}
	}
	c.noteFile(func(f *audit.FileFacts) { f.Deliver = kit.DeliverHandle })
	return kit.FileContent{Deliver: kit.DeliverHandle, Handle: string(h.ID), URL: h.URL(),
		ExpiresAt: h.ExpiresAt.UTC().Format(time.RFC3339), Class: class, Fallback: fallback}, nil
}

// noteFile updates the facts of the call entry's file object (RunResult.File).
func (c *runCtx) noteFile(update func(*audit.FileFacts)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, _ := c.file.(*audit.FileFacts)
	if f == nil {
		f = &audit.FileFacts{Size: -1}
		c.file = f
	}
	update(f)
}

// fileObject is the call entry's file object, nil for an op that downloaded nothing.
func (c *runCtx) fileObject() any {
	c.mu.Lock()
	f, _ := c.file.(*audit.FileFacts)
	c.mu.Unlock()
	if f == nil {
		return nil
	}
	var namer audit.FileNamer
	if c.rt.cfg.Files != nil {
		namer = c.rt.cfg.Files.Namer
	}
	return audit.FileObject(c, namer, c.call.Descriptor.Workspace, *f)
}

// declaredClass is the class the declared type gives before any byte ("" when nothing can tell).
func (c *runCtx) declaredClass(meta kit.FileMeta) string {
	f := c.rt.cfg.Files
	if f == nil || f.Sniffer == nil || kit.NormalizeMediaType(meta.Type) == "" {
		return ""
	}
	_, class, _ := f.Sniffer.Class(meta.Type, nil)
	return string(class)
}

// nameTypes are the plain-text types a file name's extension declares when the service declares no type (the
// Telegram Bot API declares none): text an inline download returns as content.text. Never active content (HTML,
// SVG, scripts) and never a binary type: those stay unknown. The sniff still checks the bytes as it checks a
// service's declaration, so a binary file named .txt falls back to a handle. Source and config files are plain text
// too: never a script a shell or browser runs (.sh, .js, .html), which stay unknown.
var nameTypes = func() map[string]string {
	m := map[string]string{".txt": "text/plain", ".text": "text/plain", ".log": "text/plain",
		".md": "text/markdown", ".markdown": "text/markdown", ".csv": "text/csv", ".tsv": "text/tab-separated-values",
		".json": "application/json", ".yaml": "application/yaml", ".yml": "application/yaml",
		".xml": "application/xml", ".toml": "application/toml", ".sql": "application/sql"}
	for _, ext := range sourceExts {
		m[ext] = "text/plain"
	}
	return m
}()

// sourceExts are source and config file extensions read as plain text.
var sourceExts = []string{".py", ".pyi", ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".groovy", ".c", ".h",
	".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".fs", ".rb", ".php", ".swift", ".m", ".mm", ".ts", ".mts",
	".cts", ".dart", ".lua", ".r", ".jl", ".ex", ".exs", ".erl", ".hrl", ".hs", ".ml", ".mli", ".clj", ".cljs",
	".elm", ".nim", ".zig", ".v", ".sv", ".vhd", ".proto", ".graphql", ".gql", ".tf", ".hcl", ".ini", ".cfg",
	".conf", ".properties", ".env", ".rst", ".adoc", ".tex", ".bib", ".diff", ".patch", ".srt", ".vtt",
	".gradle", ".cmake", ".mk", ".dockerfile", ".editorconfig", ".gitignore", ".gitattributes", ".lock"}

// declaredType is the type a file's metadata declares, normalised: the service's, else (when it declares none or
// application/octet-stream, which says nothing) the plain-text type its name's extension gives (nameTypes), else "".
func declaredType(meta kit.FileMeta) string {
	if t := kit.NormalizeMediaType(meta.Type); t != "" && t != "application/octet-stream" {
		return t
	}
	return nameTypes[strings.ToLower(path.Ext(meta.Name))]
}

// inlineFallback decides an inline request from the metadata alone (25 Output: inline): "" to fetch now, or why it
// falls back to a handle.
func inlineFallback(sn core.FileSniffer, meta kit.FileMeta) string {
	declared := declaredType(meta)
	if declared == "" {
		return kit.FallbackUnknown
	}
	if _, class, textLike := sn.Class(declared, nil); class != core.FileClassText || !textLike {
		return kit.FallbackBinary
	}
	if n := inlineSize(meta); n < 0 || n > core.FileInlineMax {
		return kit.FallbackSize
	}
	return ""
}

// inlineSize is the most bytes an inline transfer of the file can deliver: its exact size, else the bound its
// metadata gives (kit.FileMeta.SizeAtMost: a mail part's, from its encoded size), else -1 (unknown, never inline).
func inlineSize(meta kit.FileMeta) int64 {
	switch {
	case meta.Size >= 0:
		return meta.Size
	case meta.SizeAtMost > 0:
		return meta.SizeAtMost
	}
	return -1
}

// overBound reports whether an inline step was refused for bytes past the bound the metadata gave on an unknown
// size (kit.FileMeta.SizeAtMost), below the cap: the service's listing was wrong (an IMAP server's part size is its
// own count), not the file too large for the cap, so the call falls back to a handle as for an unknown size.
func overBound(tr *Transfer, err error) bool {
	return tr != nil && tr.bounded && kelso.CodeOf(err) == problem.FileTooLarge
}

// sizeFallback answers an inline request with a handle, the file too large (or of unknown size) to return inline.
func (c *runCtx) sizeFallback(meta kit.FileMeta, bind map[string]string, res kit.FileResult) (*kit.Delivery, error) {
	content, err := c.createHandle(meta, bind, kit.FallbackSize)
	if err != nil {
		return nil, err
	}
	res.Content = content
	return &kit.Delivery{Result: res}, nil
}

// inline fetches a small declared text file now and returns it as content.text; the pipeline screens it as the
// op's free text and commits its taint before the response is written. Anything else falls back to a handle.
func (c *runCtx) inline(fr *fileRequest, meta kit.FileMeta, bind map[string]string, res kit.FileResult) (*kit.Delivery, error) {
	f := c.rt.cfg.Files
	if fb := inlineFallback(f.Sniffer, meta); fb != "" {
		content, err := c.createHandle(meta, bind, fb)
		if err != nil {
			return nil, err
		}
		res.Content = content
		return &kit.Delivery{Result: res}, nil
	}
	size := inlineSize(meta)
	release, err := f.Budget.Reserve(c.call.Descriptor.Workspace, core.AnswerCopies(c)*size)
	if err != nil {
		return nil, err
	}
	defer core.UntilAnswered(c, release) // the text becomes part of the response
	tr, err := c.fileStep(fr, meta, size)
	if err != nil {
		if tr != nil {
			// The step reached a broker (or may have, on a timeout): its grant goes on a file.fetched entry.
			facts := audit.FileFacts{Deliver: kit.DeliverInline, Name: meta.Name,
				TypeDeclared: kit.NormalizeMediaType(meta.Type), Size: meta.Size, Hosts: tr.Hosts(),
				SHA256Source: tr.SourceSHA256(), Binding: c.op.File.Binding}
			if aerr := c.auditTransfer(tr, facts, err); aerr != nil {
				return nil, aerr
			}
			if overBound(tr, err) {
				return c.sizeFallback(meta, bind, res)
			}
		}
		return nil, err
	}
	body, rerr := io.ReadAll(io.LimitReader(tr, size+1))
	tr.Close()
	head := body[:min(len(body), core.FileSniffBytes)]
	declared := declaredType(meta)
	safe, class, textLike := f.Sniffer.Class(declared, head)
	facts := audit.FileFacts{Deliver: kit.DeliverInline, Name: meta.Name, TypeDeclared: kit.NormalizeMediaType(meta.Type),
		TypeSniffed: safe, Class: string(class), Size: int64(len(body)), Hosts: tr.Hosts(),
		SHA256Source: tr.SourceSHA256(), Binding: c.op.File.Binding}
	if rerr != nil {
		facts.Size = int64(len(body))
		clear(body)
		if aerr := c.auditTransfer(tr, facts, rerr); aerr != nil {
			return nil, aerr
		}
		if overBound(tr, rerr) {
			return c.sizeFallback(meta, bind, res)
		}
		return nil, rerr
	}
	if f.Policy != nil && class == core.FileClassText && textLike {
		// The allowlist after the sniff, as the handle path's content gate applies it: text declared text/plain that
		// sniffs as HTML, SVG or script is refused, not returned as content.text.
		d := c.call.Descriptor
		if err := f.Policy.CheckInline(c, d.Workspace, d.Connection, declared, head); err != nil {
			clear(body)
			if aerr := c.auditTransfer(tr, facts, err); aerr != nil {
				return nil, aerr
			}
			return nil, err
		}
	}
	if class != core.FileClassText || !textLike || !utf8.Valid(body) {
		// The sniff shows binary: the inline call answers with the fallback, never the bytes.
		clear(body)
		facts.Class = string(core.FileClassBinary)
		if aerr := c.auditTransfer(tr, facts, kelso.New(problem.FileTypeRefused, "inline: not text")); aerr != nil {
			return nil, aerr
		}
		content, err := c.createHandle(meta, bind, kit.FallbackBinary)
		if err != nil {
			return nil, err
		}
		res.Content = content
		return &kit.Delivery{Result: res}, nil
	}
	// The step's entry is written before the filter runs, so it says what the broker streamed and no digest of what
	// is delivered: the call's entry has that one.
	facts.Screened = true
	if err := c.auditTransfer(tr, facts, nil); err != nil {
		return nil, err
	}
	sum := tr.SHA256()
	facts.SHA256 = sum[:]
	c.noteFile(func(f *audit.FileFacts) { *f = facts })
	res.Content = kit.FileContent{Deliver: kit.DeliverInline, Class: kit.ClassText, Screened: true, Text: string(body),
		SHA256: hexOf(sum[:])}
	return &kit.Delivery{Result: res}, nil
}
