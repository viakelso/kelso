package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"mime"
	"net/http"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/inject"
	"viakelso.com/kelso/screen/markers"
)

// The deliverer (25 Handles, Streaming, Content). One delivery:
//
//  1. Buffers the head of the transfer within the memory budget: a text-like file up to FileScreenMax, a binary file
//     up to FileScreenMax too (for the printable-run scan), a blob up to its max. A transfer that ends early, or
//     whose size or digest disagrees with the broker's trailer or the declared size, fails here, before anything is
//     committed or sent.
//  2. Decides what the reader gets: a text-like file up to FileScreenMax is screened (screen.go) and sent as the
//     screened text (UTF-8, with the pipeline's markers; Kelso-Transformed: true) when screening changed it, and
//     as its original bytes when it didn't (the untrusted delimiters only in Blob, a model's view); a
//     text-like file classed binary that screening would change, a text-like file over FileScreenMax, and a binary
//     file up to FileScreenMax whose printable runs hold a secret, OTP or auth link (unless the connection lets
//     them through: then marked) or a token of kelso's own are withheld as a whole (a withheld marker,
//     Kelso-Transformed: true); other binary content is sent as is.
//  3. Commits the taint (TaintTracker.RaiseTo, never lowering) and records the file's itm_ reference and any
//     withheld values in one transaction, before the response headers. A failed commit sends nothing.
//  4. Sends the bytes in FileChunk pieces, then the Repr-Digest trailer of what was sent. A binary file over
//     FileScreenMax streams on after its buffered head; if its transfer then ends early or its digest is off, the
//     response is cut (no trailer) and an error returned.

// DelivererConfig wires a Deliverer. Withheld is optional: without it withheld values are not recorded (the marker is
// sent all the same). Tx is not: an agent that is handed the file gets its taint from the record.
type DelivererConfig struct {
	Screen   Screener
	Taints   core.TaintTracker
	Budget   core.FileBudget
	Withheld core.WithheldStore
	Tx       TxFunc
	Rand     io.Reader // withheld ids; nil is crypto/rand
	// Rules say whether a connection lets sensitive text through; without them a binary file with some is withheld.
	Rules FileRulesSource
	// Issuer is the gateway's own, which tells its access tokens from other JWTs in a binary file.
	Issuer string
}

// Deliverer is the gateway's core.FileDeliverer.
type Deliverer struct{ cfg DelivererConfig }

var _ core.FileDeliverer = (*Deliverer)(nil)

// NewDeliverer returns a Deliverer.
func NewDeliverer(cfg DelivererConfig) (*Deliverer, error) {
	if cfg.Screen == nil || cfg.Taints == nil || cfg.Budget == nil || cfg.Tx == nil {
		return nil, errors.New("files: Screen, Taints, Budget and Tx are required")
	}
	return &Deliverer{cfg: cfg}, nil
}

// errTransfer is a transfer that ended early or whose size or digest is off.
func errTransfer() error {
	return kelso.New(problem.UpstreamError, "the file transfer was cut or altered")
}

// plan is what one delivery sends.
type plan struct {
	body        []byte // sent first
	rest        bool   // then the rest of the source (a binary file over the buffer)
	typ         string
	transformed bool
	withheld    bool
	untrusted   string // the Kelso-Untrusted value: UntrustedInjection, UntrustedSensitive, UntrustedUnscreened or ""
	taint       core.Taint
	values      []screen.WithheldValue
	// the source's running digest and size, for the trailer check of a streamed rest
	src hash.Hash
	n   int64
}

// HTTP implements core.FileDeliverer.
func (dl *Deliverer) HTTP(ctx context.Context, w http.ResponseWriter, d core.FileDelivery) (core.FileSent, error) {
	limit := int64(core.FileScreenMax)
	copies := int64(1)
	if d.TextLike {
		copies = 2 // the screened text beside the file's
	}
	pl, release, err := dl.prepare(ctx, d, limit, true, copies)
	if err != nil {
		return core.FileSent{}, err
	}
	defer release()
	name, err := dl.headerName(ctx, d)
	if err != nil {
		return core.FileSent{}, err
	}
	if err := dl.commit(ctx, d, pl); err != nil {
		return core.FileSent{}, err
	}
	h := w.Header()
	size := int64(len(pl.body)) // what is sent: the buffered (screened, withheld) body, or the declared file size
	if pl.rest {
		size = d.Size
	}
	SetHeaders(h, pl.typ, name, size, d.Handle)
	if pl.transformed || pl.withheld {
		h.Set(HeaderTransformed, "true")
	}
	if pl.untrusted != "" {
		h.Set(HeaderUntrusted, pl.untrusted)
	}
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	sent := sha256.New()
	var n int64
	write := func(b []byte) error {
		for len(b) > 0 {
			k := min(len(b), core.FileChunk)
			if _, err := w.Write(b[:k]); err != nil {
				return err
			}
			sent.Write(b[:k])
			n += int64(k)
			b = b[k:]
			_ = rc.Flush()
		}
		return nil
	}
	if err := write(pl.body); err != nil {
		return core.FileSent{}, err
	}
	if pl.rest {
		buf := make([]byte, core.FileChunk)
		for {
			k, rerr := d.Source.Read(buf)
			if k > 0 {
				pl.src.Write(buf[:k])
				pl.n += int64(k)
				if err := write(buf[:k]); err != nil {
					return core.FileSent{}, err
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				return core.FileSent{}, errTransfer()
			}
			if err := ctx.Err(); err != nil {
				return core.FileSent{}, err
			}
		}
		if !trailerOK(d, pl.src, pl.n) {
			return core.FileSent{}, errTransfer()
		}
	}
	var sum [32]byte
	copy(sum[:], sent.Sum(nil))
	h.Set(HeaderReprDigest, ReprDigest(sum))
	return core.FileSent{Size: n, SHA256: sum, Transformed: pl.transformed || pl.withheld, Taint: pl.taint,
		Withheld: pl.withheld, Untrusted: pl.untrusted}, nil
}

// Blob implements core.FileDeliverer: the content an MCP resources/read embeds, up to max bytes
// (file_too_large_for_mcp otherwise, checked against the declared size before any byte is read).
func (dl *Deliverer) Blob(ctx context.Context, d core.FileDelivery, max int64) ([]byte, core.FileSent, error) {
	if d.Size > max {
		return nil, core.FileSent{}, kelso.New(problem.FileTooLargeForMCP, "")
	}
	pl, release, err := dl.prepare(ctx, d, max, false, core.AnswerCopies(ctx))
	if err != nil {
		return nil, core.FileSent{}, err
	}
	defer core.UntilAnswered(ctx, release) // the caller writes the content into its response
	if err := dl.commit(ctx, d, pl); err != nil {
		return nil, core.FileSent{}, err
	}
	out := pl.body // prepare's own, and nothing else keeps it
	return out, core.FileSent{Size: int64(len(out)), SHA256: sha256.Sum256(out),
		Transformed: pl.transformed || pl.withheld, Taint: pl.taint, Withheld: pl.withheld, Untrusted: pl.untrusted}, nil
}

// prepare buffers and decides (steps 1 and 2). stream says the rest of a binary file over limit may follow the
// buffer (HTTP); without it a file over limit is file_too_large_for_mcp. copies is how many times the buffer counts
// against the budget, for what is made of it.
func (dl *Deliverer) prepare(ctx context.Context, d core.FileDelivery, limit int64, stream bool, copies int64) (*plan, func(), error) {
	if d.Source == nil {
		return nil, nil, kelso.New(problem.Internal, "files: no source")
	}
	bufMax := limit
	if d.TextLike && bufMax > core.FileScreenMax {
		bufMax = core.FileScreenMax // a text-like file over FileScreenMax is withheld whatever the limit
	}
	want := bufMax + 1
	if d.Size >= 0 && d.Size < bufMax {
		want = d.Size + 1
	}
	if d.TextLike && d.Size > core.FileScreenMax {
		// Declared too large to screen: withheld without reading a byte of it.
		pl := &plan{typ: d.Type, taint: d.Taint, src: sha256.New()}
		if pl.taint == "" {
			pl.taint = core.TaintNone
		}
		if err := dl.withhold(pl, d, ReasonFileUnfiltered); err != nil {
			return nil, nil, err
		}
		return pl, func() {}, nil
	}
	// One byte more than the buffer: readUpTo's probe for the end of the transfer.
	release, err := dl.cfg.Budget.Reserve(d.Workspace, copies*(want+1))
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	pl := &plan{typ: d.Type, taint: d.Taint, src: sha256.New()}
	if pl.taint == "" {
		pl.taint = core.TaintNone
	}
	buf, complete, err := readUpTo(ctx, d.Source, want)
	if err != nil {
		return nil, nil, err
	}
	pl.src.Write(buf)
	pl.n = int64(len(buf))
	if complete && !trailerOK(d, pl.src, pl.n) {
		return nil, nil, errTransfer()
	}
	let := false
	if dl.cfg.Rules != nil && !d.TextLike {
		r, err := dl.cfg.Rules.FileRules(ctx, d.Workspace, d.Def.Connection)
		if err != nil {
			return nil, nil, kelso.Wrap(problem.Internal, err, "files policy")
		}
		let = r.LetsSensitiveThrough
	}
	switch {
	case d.TextLike && !complete:
		if err := dl.withhold(pl, d, ReasonFileUnfiltered); err != nil {
			return nil, nil, err
		}
	case d.TextLike:
		if err := dl.screen(ctx, pl, d, buf, !stream); err != nil {
			return nil, nil, err
		}
	case !complete && !stream:
		return nil, nil, kelso.New(problem.FileTooLargeForMCP, "")
	case !complete:
		pl.body, pl.rest = buf, true // over the scan limit: streamed unscanned (25 Binary files)
		pl.untrusted = UntrustedUnscreened
	default:
		pl.body, pl.untrusted = buf, UntrustedUnscreened
		if int64(len(buf)) > core.FileScreenMax {
			break
		}
		if r := residueOf(ctx, buf, dl.cfg.Issuer); r.withholds(let) {
			if err := dl.withhold(pl, d, ReasonFileFiltered); err != nil {
				return nil, nil, err
			}
		} else if r.sensitive {
			pl.untrusted = UntrustedSensitive
		}
	}
	if pl.withheld || pl.transformed {
		clear(buf)
	}
	ok = true
	return pl, release, nil
}

// screen screens a text-like file and decides between its bytes, its screened text and withholding it. delimit
// wraps the screened text in the untrusted delimiters, for content a model reads as it is sent (Blob, MCP
// resources/read); a file sent as bytes (HTTP: a handle, the CLI's and kelso mcp's local paths) never carries them, so
// one the screen leaves unchanged is sent as its original bytes and matches the service's SHA-256.
func (dl *Deliverer) screen(ctx context.Context, pl *plan, d core.FileDelivery, b []byte, delimit bool) error {
	session := core.SessionRef{ID: d.Session, Taint: core.TaintNone}
	if d.Session != "" {
		t, err := dl.cfg.Taints.Current(ctx, d.Workspace, d.Session)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "session taint")
		}
		session.Taint = t
	}
	fs, err := screenFileText(ctx, dl.cfg.Screen, d, session, b, delimit)
	if err != nil {
		return err
	}
	pl.taint = maxTaint(pl.taint, fs.out.Taint)
	if letThrough(fs.out) {
		pl.untrusted = UntrustedSensitive
	}
	if injectionHit(fs.out, "content") {
		pl.untrusted = UntrustedInjection // the saved file says so, not only the session's taint
	}
	switch {
	case d.Class == core.FileClassBinary && !fs.changed:
		pl.body = b // disguised text the screen leaves alone goes out as the original bytes
	case d.Class == core.FileClassBinary || fs.dropped:
		// Disguised text the screen would change (kelso can't edit a binary's bytes safely), or content the filter
		// replaced as a whole: the whole file is withheld.
		return dl.withhold(pl, d, ReasonFileFiltered)
	case fs.text == string(b), !delimit && !fs.changed:
		pl.body = b
	default:
		// The screened text: markers, masks (and, for a model's view, the untrusted delimiters), in UTF-8.
		pl.body, pl.transformed, pl.values = []byte(fs.text), true, fs.out.Withheld
		pl.typ = utf8Type(d.Type)
	}
	return nil
}

// withhold replaces the content with a withheld marker. The value recorded under its id names the file, never its bytes
// (no content store): content release delivers the original through a one-time handle.
func (dl *Deliverer) withhold(pl *plan, d core.FileDelivery, reason string) error {
	id, err := markers.NewWithheldID(dl.cfg.Rand)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "withheld id")
	}
	ref, err := json.Marshal(map[string]any{"file": map[string]any{"handle": d.Handle, "call": d.Call,
		"reason": reason}})
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "withheld value")
	}
	pl.body = []byte(markers.Withheld(reason, id))
	pl.typ = "text/plain; charset=utf-8"
	pl.withheld, pl.transformed, pl.rest, pl.untrusted = true, false, false, ""
	pl.values = []screen.WithheldValue{{ID: id, Path: "content", Reason: reason, Value: ref}}
	return nil
}

// commit raises the session that the requester's reads raise to the delivery's taint, then records it under the
// handle and the item reference, and the withheld values, in one transaction (step 3).
func (dl *Deliverer) commit(ctx context.Context, d core.FileDelivery, pl *plan) error {
	if d.Session != "" {
		if err := dl.cfg.Taints.RaiseRead(ctx, d.Principal, d.Session, pl.taint); err != nil {
			return kelso.Wrap(problem.Internal, err, "taint")
		}
	}
	var refs []core.Ref
	for _, ref := range []core.Ref{core.Ref(d.Handle), d.Item} {
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	put := dl.cfg.Withheld != nil && len(pl.values) > 0
	if len(refs) == 0 && !put {
		return nil
	}
	return dl.cfg.Tx(ctx, d.Workspace, func(q *store.Queries) error {
		if len(refs) > 0 {
			if err := dl.cfg.Taints.Record(ctx, q, d.Workspace, core.OwnerOf(d.Principal), refs, pl.taint); err != nil {
				return err
			}
		}
		if put {
			return dl.cfg.Withheld.Put(ctx, q, d.Workspace, core.WithheldOwner{Session: d.Session, Call: d.Call,
				Connection: d.Def.Connection.ID, Origin: core.Origin{Connection: d.Def.Connection.ID,
					Consumer: d.Principal.Consumer(), Scopes: d.Def.Scopes}}, pl.values) // the seal binds the connection
		}
		return nil
	})
}

// readUpTo reads up to n bytes of src; complete is true when src ended (io.EOF) within them. An early end of the
// transfer is an error.
func readUpTo(ctx context.Context, src core.FileSource, n int64) ([]byte, bool, error) {
	var b bytes.Buffer
	chunk := make([]byte, core.FileChunk)
	for int64(b.Len()) < n {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		k, err := src.Read(chunk[:min(int64(len(chunk)), n-int64(b.Len()))])
		b.Write(chunk[:k])
		if errors.Is(err, io.EOF) {
			return b.Bytes(), true, nil
		}
		if err != nil {
			return nil, false, errTransfer()
		}
	}
	// n bytes read: complete only if the source ends right here.
	k, err := src.Read(chunk[:1])
	switch {
	case k == 0 && errors.Is(err, io.EOF):
		return b.Bytes(), true, nil
	case err != nil && !errors.Is(err, io.EOF):
		return nil, false, errTransfer()
	}
	b.Write(chunk[:k])
	if errors.Is(err, io.EOF) {
		return b.Bytes(), true, nil
	}
	return b.Bytes(), false, nil
}

// trailerOK checks a finished transfer against the broker's trailer and the declared size.
func trailerOK(d core.FileDelivery, h hash.Hash, n int64) bool {
	tr, ok := d.Source.Trailer()
	if !ok || n < 0 || tr.Size != uint64(n) || d.Size >= 0 && d.Size != n {
		return false
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum == tr.SHA256
}

// utf8Type is the safe type of screened text, which is UTF-8 whatever the file's encoding. A type served as
// application/octet-stream (active content) stays so.
func utf8Type(safe string) string {
	mt, params, err := mime.ParseMediaType(safe)
	switch {
	case err != nil:
		return "application/octet-stream"
	case !strings.HasPrefix(mt, "text/") && mt != "application/json" && mt != "application/xml":
		return safe
	}
	params["charset"] = "utf-8"
	return mime.FormatMediaType(mt, params)
}

// maxTaint is the higher of two taints; an unknown value ranks above high, so a corrupt one fails closed.
func maxTaint(a, b core.Taint) core.Taint {
	if taintRank(b) > taintRank(a) {
		return b
	}
	return a
}

func taintRank(t core.Taint) int {
	switch t {
	case "", core.TaintNone:
		return 0
	case core.TaintBase:
		return 1
	case core.TaintHigh:
		return 2
	}
	return 3
}

// headerName is the file name Content-Disposition carries: the sanitised name when the screen leaves file.name as it
// is, and the generic download-<handle> name when a rule masks, removes or withholds anything in it (an OTP or a secret
// in a file name must not go out in a header the call result masked) or the injection screen hits it: the header has no
// delimiters, and the name becomes the saved file's path, which a model reads as it is.
func (dl *Deliverer) headerName(ctx context.Context, d core.FileDelivery) (string, error) {
	if d.Meta.Name == "" {
		return d.Name, nil
	}
	session := core.SessionRef{ID: d.Session, Taint: core.TaintNone}
	if d.Session != "" {
		t, err := dl.cfg.Taints.Current(ctx, d.Workspace, d.Session)
		if err != nil {
			return "", kelso.Wrap(problem.Internal, err, "session taint")
		}
		session.Taint = t
	}
	items, err := json.Marshal(screenDoc{File: screenFile{Name: d.Meta.Name}, Target: d.Targets})
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "file name screening")
	}
	// No delimiters: the header carries the name itself, and a delimited name never equals the service's, which turned
	// every name from an untrusted author into download-<handle>.
	out, err := dl.cfg.Screen.ScreenItems(ctx, d.Principal, session, d.Def, items, pipeline.ScreenOpts{NoDelimit: true})
	if err != nil {
		return "", err
	}
	var got struct {
		File struct {
			Name *string `json:"name"`
		} `json:"file"`
	}
	if screeningChanged(out, "file") || injectionHit(out, "file") || json.Unmarshal(out.Output, &got) != nil ||
		got.File.Name == nil || *got.File.Name != d.Meta.Name {
		return SanitizeName("", d.Handle), nil
	}
	return d.Name, nil
}

// injectionHit reports whether the injection screen hit a field under prefix: a level above base, or a reason
// other than the author's trust and the taint switch (a hit permissive mode leaves at base).
func injectionHit(out pipeline.Screened, prefix string) bool {
	for _, f := range out.Screening.Fields {
		if f.Injection == nil || (f.Path != "" && !strings.HasPrefix(f.Path, prefix)) {
			continue
		}
		if f.Injection.Level != string(inject.LevelNone) && f.Injection.Level != string(inject.LevelBase) {
			return true
		}
		for _, r := range f.Injection.Reasons {
			if r != inject.ReasonUntrustedAuthor && r != taint.ReasonTaintOff {
				return true
			}
		}
	}
	return false
}
