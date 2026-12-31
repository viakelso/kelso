package files

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"image"
	_ "image/gif"  // image dimensions for the preview
	_ "image/jpeg" // image dimensions for the preview
	_ "image/png"  // image dimensions for the preview
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
)

// StagesConfig wires Stages. Tx, Keys and Wrapper are required.
type StagesConfig struct {
	Tx      TxFunc
	Keys    Keys               // the file KEK's current version (keywrap.PurposeFileHandle)
	Wrapper keywrap.KeyWrapper // wraps each stage's data key
	Budget  core.FileBudget    // the gateway's file memory budget; nil reserves nothing
	Clock   core.Clock
	// OnDelete is told of each deleted stage (the file.stage_deleted audit entry); may be nil.
	OnDelete func(ctx context.Context, wsp core.WorkspaceID, id core.StageID, reason core.StageDeleteReason)
	// Quota is the workspace's staged bytes at once; 0 is core.StageWorkspaceQuota.
	Quota int64
	// Issuer is the gateway's own (DelivererConfig.Issuer).
	Issuer string
}

// Stages implements core.FileStages over file_stages and file_stage_chunks (25 Staging). Each
// chunk is sealed under the stage's own data key, wrapped by the workspace's file KEK, with the workspace, stage,
// sequence and last flag as associated data. Postgres never holds a plaintext byte, name or preview.
type Stages struct{ cfg StagesConfig }

var _ core.FileStages = (*Stages)(nil)

// NewStages returns a Stages.
func NewStages(cfg StagesConfig) (*Stages, error) {
	if cfg.Tx == nil || cfg.Keys == nil || cfg.Wrapper == nil {
		return nil, errors.New("files: Tx, Keys and Wrapper are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Quota <= 0 {
		cfg.Quota = core.StageWorkspaceQuota
	}
	return &Stages{cfg: cfg}, nil
}

// stageFields are the fields of a stage sealed under its key.
const (
	fieldName    = "name"
	fieldPreview = "preview"
)

func stageKeyAAD(wsp core.WorkspaceID, id core.StageID) []byte {
	return aead.Frame(string(keywrap.PurposeFileHandle), string(wsp), "file_stages", string(id), "wdek", "1")
}

func stageFieldAAD(wsp core.WorkspaceID, id core.StageID, field string) []byte {
	return aead.Frame(string(keywrap.PurposeFileHandle), string(wsp), "file_stages", string(id), field, "1")
}

// chunkAAD binds a chunk to its workspace, stage, sequence and last flag: a chunk moved to another stage or
// position, or a stage cut short by deleting its last chunk, fails to open.
func chunkAAD(wsp core.WorkspaceID, id core.StageID, seq int32, last bool) []byte {
	return aead.Frame(string(keywrap.PurposeFileHandle), string(wsp), "file_stage_chunks", string(id),
		strconv.Itoa(int(seq)), strconv.FormatBool(last), "1")
}

// stageFacts is file_stages.facts.
type stageFacts struct {
	Declared  string              `json:"declared,omitempty"`
	Sniffed   string              `json:"sniffed,omitempty"`
	Type      string              `json:"type"`
	Class     core.FileClass      `json:"class"`
	TextLike  bool                `json:"text_like,omitempty"`
	Findings  []core.StageFinding `json:"findings,omitempty"`
	Unscanned string              `json:"unscanned,omitempty"`
}

// stageNotFound answers a stage of another chain or key like an unknown one.
func stageNotFound() error { return kelso.New(problem.NotFound, "stage") }

// errStageQuota is a workspace whose staged bytes are at their quota.
func errStageQuota() error {
	return &kelso.Error{Code: problem.RateLimited, Detail: "the workspace's staged bytes are at their quota",
		RetryAfter: time.Minute}
}

// stageInUse is a stage bound to another call.
func stageInUse() error {
	return kelso.New(problem.Conflict, "stage_in_use: the stage is bound to another call; stage the file again")
}

// CleanName checks a staged file's name: at most StageNameMax bytes of valid UTF-8, no control characters, no path.
func CleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", kelso.New(problem.InvalidInput, "the file name is empty")
	case len(name) > core.StageNameMax:
		return "", kelso.New(problem.InvalidInput, "the file name is longer than 255 bytes")
	case !utf8.ValidString(name):
		return "", kelso.New(problem.InvalidInput, "the file name is not UTF-8")
	case strings.ContainsAny(name, `/\`), name == ".", name == "..":
		return "", kelso.New(problem.InvalidInput, "the file name is a path")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", kelso.New(problem.InvalidInput, "the file name has a control character")
		}
	}
	return name, nil
}

// Create implements core.FileStages.
func (s *Stages) Create(ctx context.Context, wsp core.WorkspaceID, spec core.StageSpec, body io.Reader) (core.StageFacts, error) {
	name, err := CleanName(spec.Name)
	if err != nil {
		return core.StageFacts{}, err
	}
	limit := spec.MaxBytes
	if limit <= 0 {
		limit = core.StageDefaultMax
	}
	limit = min(limit, core.StageMaxBytes)
	ch, err := chainHash(spec.Chain)
	if err != nil {
		return core.StageFacts{}, internal("chain", err)
	}
	now := s.cfg.Clock.Now()

	release := func() {}
	if s.cfg.Budget != nil {
		// One chunk in memory, plus the text kept for the detectors.
		if release, err = s.cfg.Budget.Reserve(wsp, core.StageChunk+core.StageScanMax); err != nil {
			return core.StageFacts{}, err
		}
	}
	defer release()

	k, err := s.cfg.Keys.Current(ctx, wsp, keywrap.PurposeFileHandle)
	if err != nil {
		return core.StageFacts{}, internal("file key", err)
	}
	id := core.StageID(ids.New(ids.PrefixStage))
	dek := make([]byte, aead.KeySize)
	defer clear(dek)
	_, _ = rand.Read(dek) // crypto/rand.Read never fails (Go 1.24+)
	wk, err := s.cfg.Wrapper.Wrap(ctx, k.Ref, dek, stageKeyAAD(wsp, id))
	if err != nil {
		return core.StageFacts{}, internal("wrap", err)
	}
	if wk.Ref != k.Ref {
		return core.StageFacts{}, internal("wrap", keys.ErrBackend)
	}
	nameCT, err := aead.SealWithKey(dek, []byte(name), stageFieldAAD(wsp, id, fieldName))
	if err != nil {
		return core.StageFacts{}, internal("seal", err)
	}
	expires := now.Add(core.StageTTL)
	ins := store.StageInsertParams{WorkspaceID: string(wsp), ID: string(id), ChainHash: ch, KeyKref: keys.FormatRef(k.Ref),
		KeyWdek: wk.Ciphertext, NameCt: nameCT, ExpiresAt: expires, CreatedAt: now}
	if spec.JKT != "" {
		ins.DpopJkt = &spec.JKT
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// Counted and inserted under the workspace's stage lock, so concurrent stages can't pass the quota together.
		// A stage counts at least one chunk from the start (StageUsage), so the quota bounds the open stages too.
		if err := q.StageQuotaLock(ctx, string(wsp)); err != nil {
			return internal("stage lock", err)
		}
		used, err := q.StageUsage(ctx, core.StageChunk, string(wsp), now)
		if err != nil {
			return internal("stage usage", err)
		}
		if used+core.StageChunk > s.cfg.Quota {
			return errStageQuota()
		}
		if err := q.StageInsert(ctx, ins); err != nil {
			return internal("stage insert", err)
		}
		return nil
	})
	if err != nil {
		return core.StageFacts{}, err
	}
	facts, err := s.fill(ctx, wsp, id, dek, name, spec.Declared, limit, body)
	if err != nil {
		// Nothing of a failed stage is kept.
		ctx, cancel := audit.Outlive(ctx)
		defer cancel()
		_ = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			_, err := q.StageDelete(ctx, string(wsp), string(id))
			return err
		})
		return core.StageFacts{}, err
	}
	facts.ExpiresAt = expires
	return facts, nil
}

// scanner looks at a stage's bytes as they arrive: kelso's own tokens and PEM private-key armour anywhere in the
// raw bytes (across chunk boundaries), and the first StageScanMax bytes kept for the detectors.
type scanner struct {
	issuer  string // the gateway's own
	carry   []byte
	kelso   bool
	pemKey  bool
	text    []byte
	over    bool
	maxText int
}

// scanCarry is how much of the bytes before is looked at again: a token has to lie in it whole to be found across chunks.
const scanCarry = 16 << 10

var pemKeyMarker = []byte("PRIVATE KEY-----")

func (sc *scanner) write(b []byte) {
	joined := append(sc.carry, b...) //nolint:gocritic // carry is our own copy
	sc.kelso = sc.kelso || pipeline.CarriesSecret(string(joined), sc.issuer)
	if bytes.Contains(joined, []byte("-----BEGIN ")) && bytes.Contains(joined, pemKeyMarker) {
		sc.pemKey = true
	}
	if n := len(joined); n > scanCarry {
		sc.carry = append(sc.carry[:0], joined[n-scanCarry:]...)
	} else {
		sc.carry = append(sc.carry[:0], joined...)
	}
	if !sc.over {
		if len(sc.text)+len(b) > sc.maxText {
			sc.over = true
			sc.text = nil
		} else {
			sc.text = append(sc.text, b...)
		}
	}
}

func errKelsoToken() error {
	return kelso.New(problem.InvalidInput, "file_refused: the file carries a kelso token; kelso never sends its own secrets")
}

// fill streams body into the stage's chunks and completes the stage with its facts.
func (s *Stages) fill(ctx context.Context, wsp core.WorkspaceID, id core.StageID, dek []byte, name, declared string, limit int64, body io.Reader) (core.StageFacts, error) {
	br := bufio.NewReaderSize(body, 4096)
	buf := make([]byte, core.StageChunk)
	h := sha256.New()
	var size int64
	var head []byte
	sc := &scanner{issuer: s.cfg.Issuer, maxText: core.StageScanMax}
	for seq := int32(0); ; seq++ {
		if err := ctx.Err(); err != nil {
			return core.StageFacts{}, err
		}
		n, err := io.ReadFull(br, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return core.StageFacts{}, kelso.Wrap(problem.InvalidInput, err, "the upload body ended early")
		}
		last := n < len(buf)
		if !last {
			if _, perr := br.Peek(1); errors.Is(perr, io.EOF) {
				last = true
			} else if perr != nil {
				return core.StageFacts{}, kelso.Wrap(problem.InvalidInput, perr, "the upload body ended early")
			}
		}
		size += int64(n)
		if size > limit {
			return core.StageFacts{}, kelso.New(problem.FileTooLarge,
				fmt.Sprintf("the file is larger than the upload limit of %d bytes", limit))
		}
		chunk := buf[:n]
		h.Write(chunk)
		if len(head) < core.FileSniffBytes {
			head = append(head, chunk[:min(n, core.FileSniffBytes-len(head))]...)
		}
		sc.write(chunk)
		if sc.kelso {
			return core.StageFacts{}, errKelsoToken()
		}
		ct, err := aead.SealWithKey(dek, chunk, chunkAAD(wsp, id, seq, last))
		if err != nil {
			return core.StageFacts{}, internal("seal", err)
		}
		err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			// The quota holds for every chunk, not only when the stage opens: stages that opened under it
			// together must not grow past it (each counts what it holds so far). The workspace's stage lock makes
			// the count and the growth one step. The stage already counts at least one chunk (StageUsage): it grows
			// the count only past that.
			if err := q.StageQuotaLock(ctx, string(wsp)); err != nil {
				return internal("stage lock", err)
			}
			used, err := q.StageUsage(ctx, core.StageChunk, string(wsp), s.cfg.Clock.Now())
			if err != nil {
				return internal("stage usage", err)
			}
			grow := max(size, core.StageChunk) - max(size-int64(n), core.StageChunk) // size counts this chunk
			if used+grow > s.cfg.Quota {
				return errStageQuota()
			}
			if err := q.StageChunkInsert(ctx, store.StageChunkInsertParams{WorkspaceID: string(wsp), StageID: string(id),
				Seq: seq, Ct: ct, Last: last}); err != nil {
				return internal("chunk insert", err)
			}
			if n, err := q.StageGrow(ctx, int64(len(chunk)), string(wsp), string(id)); err != nil || n != 1 {
				return internal("stage grow", errors.Join(err, errors.New("stage gone")))
			}
			return nil
		})
		if err != nil {
			return core.StageFacts{}, err
		}
		if last {
			break
		}
	}
	sn := Sniff(declared, head)
	f := stageFacts{Declared: sn.Declared, Sniffed: sn.Sniffed, Type: sn.Safe, Class: sn.Class, TextLike: sn.TextLike}
	var preview string
	switch {
	case sn.TextLike && !sc.over:
		text := DecodeText(sc.text)
		if pipeline.CarriesSecret(text, s.cfg.Issuer) { // in another encoding than the raw bytes show
			return core.StageFacts{}, errKelsoToken()
		}
		spans, err := detectors.DetectContext(ctx, text, []string{screen.KindSecret, screen.KindAuthLink}, "")
		if err != nil {
			return core.StageFacts{}, internal("scan", err)
		}
		for _, sp := range spans {
			f.Findings = append(f.Findings, core.StageFinding{Kind: sp.Kind, Label: sp.Label,
				Line: 1 + strings.Count(text[:sp.Start], "\n")})
		}
		if sc.pemKey && len(spans) == 0 {
			f.Findings = append(f.Findings, core.StageFinding{Kind: screen.KindSecret, Label: "private-key"})
		}
		preview = textPreview(text, spans)
	case sn.TextLike:
		f.Unscanned = core.UnscannedSize
		if sc.pemKey {
			f.Findings = append(f.Findings, core.StageFinding{Kind: screen.KindSecret, Label: "private-key"})
		}
	default:
		f.Unscanned = core.UnscannedBinary
		if sc.pemKey {
			f.Findings = append(f.Findings, core.StageFinding{Kind: screen.KindSecret, Label: "private-key"})
		}
		preview = imagePreview(head, sn.Sniffed)
	}
	fb, err := json.Marshal(f)
	if err != nil {
		return core.StageFacts{}, internal("facts", err)
	}
	sum := h.Sum(nil)
	cp := store.StageCompleteParams{Size: size, Sha256: sum, Facts: fb, WorkspaceID: string(wsp), ID: string(id)}
	if preview != "" {
		if cp.PreviewCt, err = aead.SealWithKey(dek, []byte(preview), stageFieldAAD(wsp, id, fieldPreview)); err != nil {
			return core.StageFacts{}, internal("seal", err)
		}
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.StageComplete(ctx, cp)
		if err != nil || n != 1 {
			return internal("stage complete", errors.Join(err, errors.New("stage gone")))
		}
		return nil
	})
	if err != nil {
		return core.StageFacts{}, err
	}
	return core.StageFacts{ID: id, Name: name, Size: size, SHA256: hex.EncodeToString(sum), Declared: f.Declared,
		Sniffed: f.Sniffed, Type: f.Type, Class: f.Class, TextLike: f.TextLike, Findings: f.Findings,
		Unscanned: f.Unscanned, Preview: preview}, nil
}

// Preview limits of 25 Stage facts.
const (
	previewLines = 40
	previewBytes = 4 << 10
)

// textPreview is the first 40 lines or 4 KiB of the text with every detector hit replaced by a marker and hidden
// characters shown as escapes, so the card shows what is sent without showing a secret.
func textPreview(text string, spans []detectors.Span) string {
	var b strings.Builder
	lines := 0
	for i := 0; i < len(text) && b.Len() < previewBytes; {
		if j := spanAt(spans, i); j >= 0 {
			b.WriteString("[" + spans[j].Kind + "]")
			i = spans[j].End
			continue
		}
		r, w := utf8.DecodeRuneInString(text[i:])
		i += w
		switch {
		case r == '\n':
			lines++
			if lines >= previewLines {
				return b.String()
			}
			b.WriteRune(r)
		case r == '\t':
			b.WriteRune(r)
		case r == utf8.RuneError && w == 1, unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
			fmt.Fprintf(&b, "\\u{%x}", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func spanAt(spans []detectors.Span, i int) int {
	for j, sp := range spans {
		if sp.Start == i && sp.End > sp.Start {
			return j
		}
	}
	return -1
}

// imagePreview names a PNG, JPEG or GIF's dimensions from its header; the image itself is never decoded here.
func imagePreview(head []byte, sniffed string) string {
	switch sniffed {
	case "image/png", "image/jpeg", "image/gif":
	default:
		return ""
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(head))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return ""
	}
	return fmt.Sprintf("%s image, %d × %d px", strings.ToUpper(format), cfg.Width, cfg.Height)
}

// stageRow loads a stage and checks its owner; nil, nil when it is unknown or another chain's.
func (s *Stages) stageRow(ctx context.Context, wsp core.WorkspaceID, id core.StageID, chain core.Chain, jkt string) (*store.FileStage, error) {
	if ids.Check(ids.PrefixStage, string(id)) != nil {
		return nil, nil
	}
	want, err := chainHash(chain)
	if err != nil {
		return nil, nil //nolint:nilerr // no chain owns nothing
	}
	var row *store.FileStage
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.StageGet(ctx, string(wsp), string(id))
		if err != nil {
			return internal("stage get", err)
		}
		if len(rows) == 1 {
			row = &rows[0]
		}
		return nil
	})
	if err != nil || row == nil {
		return nil, err
	}
	stored := ""
	if row.DpopJkt != nil {
		stored = *row.DpopJkt
	}
	sameChain := subtle.ConstantTimeCompare(row.ChainHash, want) == 1
	sameKey := stored == "" || subtle.ConstantTimeCompare([]byte(stored), []byte(jkt)) == 1
	if !sameChain || !sameKey {
		return nil, nil
	}
	return row, nil
}

// unwrap opens a stage's data key.
func (s *Stages) unwrap(ctx context.Context, wsp core.WorkspaceID, row *store.FileStage) ([]byte, error) {
	var ref keywrap.KeyRef
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		ref, err = usableRef(ctx, q, wsp, row.KeyKref)
		return err
	})
	if err != nil {
		return nil, internal("open", errors.Join(errSealed, err))
	}
	dek, err := s.cfg.Wrapper.Unwrap(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: row.KeyWdek},
		stageKeyAAD(wsp, core.StageID(row.ID)))
	if err != nil || len(dek) != aead.KeySize {
		clear(dek)
		return nil, internal("open", errSealed)
	}
	return dek, nil
}

// Facts implements core.FileStages.
func (s *Stages) Facts(ctx context.Context, wsp core.WorkspaceID, id core.StageID, chain core.Chain, jkt string, call core.CallID) (core.StageFacts, error) {
	row, err := s.stageRow(ctx, wsp, id, chain, jkt)
	if err != nil {
		return core.StageFacts{}, err
	}
	if row == nil || !s.cfg.Clock.Now().Before(row.ExpiresAt) {
		return core.StageFacts{}, stageNotFound()
	}
	switch row.Status {
	case "staging":
		return core.StageFacts{}, kelso.New(problem.Conflict, "the stage is still receiving its bytes")
	case "bound":
		if call == "" || row.CallID == nil || *row.CallID != string(call) {
			return core.StageFacts{}, stageInUse()
		}
	}
	dek, err := s.unwrap(ctx, wsp, row)
	if err != nil {
		return core.StageFacts{}, err
	}
	defer clear(dek)
	name, err := aead.OpenWithKey(dek, row.NameCt, stageFieldAAD(wsp, id, fieldName))
	if err != nil {
		return core.StageFacts{}, internal("open", errSealed)
	}
	var preview []byte
	if len(row.PreviewCt) > 0 {
		if preview, err = aead.OpenWithKey(dek, row.PreviewCt, stageFieldAAD(wsp, id, fieldPreview)); err != nil {
			return core.StageFacts{}, internal("open", errSealed)
		}
	}
	var f stageFacts
	if err := json.Unmarshal(row.Facts, &f); err != nil {
		return core.StageFacts{}, internal("facts", err)
	}
	return core.StageFacts{ID: id, Name: string(name), Size: row.Size, SHA256: hex.EncodeToString(row.Sha256),
		Declared: f.Declared, Sniffed: f.Sniffed, Type: f.Type, Class: f.Class, TextLike: f.TextLike,
		Findings: f.Findings, Unscanned: f.Unscanned, Preview: string(preview), ExpiresAt: row.ExpiresAt}, nil
}

// Bind implements core.FileStages. Binding the stage to the call it is already bound to only extends it.
func (s *Stages) Bind(ctx context.Context, wsp core.WorkspaceID, id core.StageID, call core.CallID, until time.Time) error {
	now := s.cfg.Clock.Now()
	if min := now.Add(core.StageTTL); until.Before(min) {
		until = min
	}
	c := string(call)
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.StageBind(ctx, &c, string(wsp), string(id), now)
		if err != nil {
			return internal("stage bind", err)
		}
		if n != 1 {
			rows, err := q.StageGet(ctx, string(wsp), string(id))
			if err != nil {
				return internal("stage get", err)
			}
			if len(rows) != 1 || !now.Before(rows[0].ExpiresAt) {
				return stageNotFound()
			}
			if rows[0].CallID == nil || *rows[0].CallID != c {
				return stageInUse()
			}
		}
		if _, err := q.StageExtend(ctx, until, string(wsp), string(id), &c); err != nil {
			return internal("stage extend", err)
		}
		return nil
	})
}

// Delete implements core.FileStages.
func (s *Stages) Delete(ctx context.Context, wsp core.WorkspaceID, id core.StageID, reason core.StageDeleteReason) error {
	var n int64
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n, err = q.StageDelete(ctx, string(wsp), string(id))
		if err != nil {
			return internal("stage delete", err)
		}
		return nil
	})
	if err == nil && n == 1 && s.cfg.OnDelete != nil {
		s.cfg.OnDelete(ctx, wsp, id, reason)
	}
	return err
}

// Sweep deletes the workspace's stages past their expiry and returns how many.
func (s *Stages) Sweep(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n, err = q.StageSweep(ctx, string(wsp), s.cfg.Clock.Now())
		return err
	})
	return n, err
}

// Open implements core.FileStages.
func (s *Stages) Open(ctx context.Context, wsp core.WorkspaceID, id core.StageID, call core.CallID) (io.ReadCloser, error) {
	var row *store.FileStage
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.StageGet(ctx, string(wsp), string(id))
		if err != nil {
			return internal("stage get", err)
		}
		if len(rows) == 1 {
			row = &rows[0]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if row == nil || row.Status != "bound" || row.CallID == nil || *row.CallID != string(call) {
		return nil, stageNotFound()
	}
	dek, err := s.unwrap(ctx, wsp, row)
	if err != nil {
		return nil, err
	}
	return &stageReader{s: s, ctx: ctx, wsp: wsp, id: id, dek: dek, want: bytes.Clone(row.Sha256), size: row.Size,
		h: sha256.New()}, nil
}

// errStageChanged is a stage whose chunks no longer add up to its facts.
var errStageChanged = errors.New("files: the staged bytes do not match the stage")

// stageReader reads a stage's chunks one at a time, opens each and re-hashes the whole: it fails rather than
// return its final bytes when the size or the SHA-256 differ from the stage's facts.
type stageReader struct {
	s    *Stages
	ctx  context.Context //nolint:containedctx // one read of one stage
	wsp  core.WorkspaceID
	id   core.StageID
	dek  []byte
	want []byte
	size int64

	h    hash.Hash
	got  int64
	seq  int32
	buf  []byte
	done bool
	err  error
}

func (r *stageReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			r.err = io.EOF
			return 0, io.EOF
		}
		r.err = r.next()
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *stageReader) next() error {
	var rows []store.StageChunksRow
	err := r.s.cfg.Tx(r.ctx, r.wsp, func(q *store.Queries) error {
		var err error
		rows, err = q.StageChunks(r.ctx, string(r.wsp), string(r.id), r.seq, 1)
		return err
	})
	if err != nil {
		return internal("stage chunks", err)
	}
	if len(rows) != 1 || rows[0].Seq != r.seq {
		return internal("stage chunks", errStageChanged)
	}
	pt, err := aead.OpenWithKey(r.dek, rows[0].Ct, chunkAAD(r.wsp, r.id, r.seq, rows[0].Last))
	if err != nil {
		return internal("stage chunks", errStageChanged)
	}
	r.h.Write(pt)
	r.got += int64(len(pt))
	r.seq++
	if r.got > r.size {
		return internal("stage chunks", errStageChanged)
	}
	if rows[0].Last {
		if r.got != r.size || subtle.ConstantTimeCompare(r.h.Sum(nil), r.want) != 1 {
			return internal("stage chunks", errStageChanged)
		}
		r.done = true
	}
	r.buf = pt
	return nil
}

func (r *stageReader) Close() error {
	clear(r.dek)
	r.err = errors.New("files: stage reader closed")
	return nil
}

// StageService serves POST /v1/stages (httpapi.FileStager): the principal's chain and DPoP key own the stage, and
// the workspace's files.max_bytes caps it (default core.StageDefaultMax, never over core.StageMaxBytes).
type StageService struct {
	Stages   *Stages
	Handles  *Handles        // the principal's DPoP key
	Rules    FileRulesSource // files.max_bytes; nil uses the default
	OnStaged func(ctx context.Context, p core.Principal, f core.StageFacts)
}

// Stage implements httpapi.FileStager.
func (s StageService) Stage(ctx context.Context, p core.Principal, name, declared string, body io.Reader) (core.StageFacts, error) {
	if !p.HasScope(core.ScopeOpsWrite) {
		return core.StageFacts{}, core.MissingScope(p, core.ScopeOpsWrite)
	}
	jkt, err := s.Handles.JKT(ctx, p)
	if err != nil {
		return core.StageFacts{}, err
	}
	limit := int64(core.StageDefaultMax)
	if s.Rules != nil {
		r, err := s.Rules.FileRules(ctx, p.Workspace, core.ConnectionRef{})
		if err != nil {
			return core.StageFacts{}, kelso.Wrap(problem.Internal, err, "files policy")
		}
		if r.MaxBytes > 0 {
			limit = r.MaxBytes
		}
	}
	f, err := s.Stages.Create(ctx, p.Workspace, core.StageSpec{Chain: p.Chain, JKT: jkt, Name: name, Declared: declared,
		MaxBytes: limit}, body)
	if err == nil && s.OnStaged != nil {
		s.OnStaged(ctx, p, f)
	}
	return f, err
}
