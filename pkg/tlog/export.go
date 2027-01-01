package tlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// The export format (12 Export) is JSON Lines. Each line is one object with a "type":
//
//	{"type":"start","seq":S,"chain":"<b64 chain(S-1)>","frontier":["<b64>",…]}   only when the export starts at S > 1
//	{"type":"entry", …Record}                                                       entries in sequence order, with salts
//	{"type":"checkpoint","signed_note":"…","cosignatures":["…"]}                  right after the entry with seq = size
//
// An export ends with the checkpoint covering its last entry, so a receiver verifies it offline with
// VerifyExport and the log's public keys. The start record isn't trusted: a wrong chain value or frontier shows as
// a broken chain or a root mismatch at the next signed checkpoint.

// Export line types.
const (
	LineStart      = "start"
	LineEntry      = "entry"
	LineCheckpoint = "checkpoint"
)

// MaxLineBytes caps one export line.
const MaxLineBytes = 4*(MaxEntryBytes+MaxContentBytes) + MaxNoteBytes

// Start is the first line of an export that doesn't begin at the first entry.
type Start struct {
	Seq      uint64   `json:"seq"`
	Chain    []byte   `json:"chain"`
	Frontier [][]byte `json:"frontier"`
}

// CheckpointLine is a signed checkpoint with the cosignatures the gateway holds for it.
type CheckpointLine struct {
	SignedNote   string   `json:"signed_note"`
	Cosignatures []string `json:"cosignatures,omitempty"`
}

type startLine struct {
	Type string `json:"type"`
	Start
}

type entryLine struct {
	Type string `json:"type"`
	Record
}

type checkpointLine struct {
	Type string `json:"type"`
	CheckpointLine
}

// ExportWriter writes an export.
type ExportWriter struct {
	w   io.Writer
	err error
}

// NewExportWriter returns a writer on w. Callers buffer w themselves when they need to.
func NewExportWriter(w io.Writer) *ExportWriter { return &ExportWriter{w: w} }

func (e *ExportWriter) write(l any) error {
	if e.err != nil {
		return e.err
	}
	b, err := json.Marshal(l)
	if err != nil {
		e.err = fmt.Errorf("tlog: export: %w", err)
		return e.err
	}
	b = append(b, '\n')
	if _, err := e.w.Write(b); err != nil {
		e.err = fmt.Errorf("tlog: export: %w", err)
	}
	return e.err
}

// Start writes the start line (exports from seq > 1).
func (e *ExportWriter) Start(seq uint64, chain Hash, frontier []Hash) error {
	s := Start{Seq: seq, Chain: append([]byte(nil), chain[:]...), Frontier: make([][]byte, len(frontier))}
	for i, h := range frontier {
		s.Frontier[i] = append([]byte(nil), h[:]...)
	}
	return e.write(startLine{Type: LineStart, Start: s})
}

// Entry writes an entry line.
func (e *ExportWriter) Entry(r Record) error { return e.write(entryLine{Type: LineEntry, Record: r}) }

// Checkpoint writes a checkpoint line.
func (e *ExportWriter) Checkpoint(c CheckpointLine) error {
	return e.write(checkpointLine{Type: LineCheckpoint, CheckpointLine: c})
}

// decodeLine decodes one export line strictly: known type, no unknown members, nothing after the object.
func decodeLine(raw []byte) (any, error) {
	// encoding/json matches member names case-insensitively and keeps the last of duplicate members; an export
	// line must name each member exactly once, exactly as written.
	keys, typ, err := members(raw)
	if err != nil {
		return nil, err
	}
	var v any
	var allowed []string
	switch typ {
	case LineStart:
		v, allowed = &startLine{}, []string{"type", "seq", "chain", "frontier"}
	case LineEntry:
		v, allowed = &entryLine{}, []string{"type", "seq", "kind", "time", "entry", "salt", "commit", "leaf", "prev", "state", "redacted",
			"withheld", "content", "content_salt"}
	case LineCheckpoint:
		v, allowed = &checkpointLine{}, []string{"type", "signed_note", "cosignatures"}
	default:
		return nil, errors.New("unknown line type")
	}
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			return nil, errors.New("unknown member")
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw[d.InputOffset():])) != 0 {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// VerifyExport verifies an export read from r: every entry, the chain, every checkpoint's signature and root, the
// erasure and prune records, and that a checkpoint covers the last entry. opts.Trusted are checkpoints the
// verifier already holds (its last verified checkpoint, a witness's), with the semantics of Verifier.Trust: the
// export must agree with each one it reaches; one before a partial export's start needs its consistency proof; one
// beyond the export's end is checkpoint_beyond_log only with opts.Complete. Unreadable lines are reported with
// their line number, not returned as errors; the error is only for a failing reader.
func VerifyExport(r io.Reader, opts VerifierOptions) (Report, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var v *Verifier
	var rep Report
	early := []Problem{}
	n := 0
	start := func(o VerifierOptions) error {
		var err error
		v, err = NewVerifier(o)
		if err != nil {
			return err
		}
		for _, p := range early {
			v.report.Add(p)
		}
		return nil
	}
	for {
		raw, tooLong, err := readLine(br)
		if err != nil && !errors.Is(err, io.EOF) {
			return rep, fmt.Errorf("tlog: read export: %w", err)
		}
		if len(raw) == 0 && !tooLong && errors.Is(err, io.EOF) {
			break
		}
		n++
		addEarly := func(p Problem) {
			if v == nil {
				early = append(early, p)
			} else {
				v.report.Add(p)
			}
		}
		var decoded any
		decErr := errors.New("line too long")
		if !tooLong {
			decoded, decErr = decodeLine(raw)
		}
		if decErr != nil {
			addEarly(Problem{Code: ProblemUnreadable, Detail: fmt.Sprintf("export line %d is unreadable", n)})
		} else {
			switch l := decoded.(type) {
			case *startLine:
				if v != nil {
					addEarly(Problem{Code: ProblemUnreadable, Detail: fmt.Sprintf("export line %d: start record not first", n)})
					break
				}
				o := opts
				o.Start = l.Seq
				o.Frontier = make([]Hash, 0, len(l.Frontier))
				ch, herr := HashFrom(l.Chain)
				for _, f := range l.Frontier {
					h, ferr := HashFrom(f)
					if ferr != nil {
						herr = ferr
					}
					o.Frontier = append(o.Frontier, h)
				}
				o.Chain = ch
				if herr != nil || l.Seq <= 1 {
					addEarly(Problem{Code: ProblemUnreadable, Detail: fmt.Sprintf("export line %d: invalid start record", n)})
					o = opts
				}
				if err := start(o); err != nil {
					early = append(early, Problem{Code: ProblemUnreadable, Detail: fmt.Sprintf("export line %d: invalid start record", n)})
					if err := start(opts); err != nil {
						return rep, err
					}
				}
			case *entryLine:
				if v == nil {
					if err := start(opts); err != nil {
						return rep, err
					}
				}
				v.Entry(l.Record)
			case *checkpointLine:
				if v == nil {
					if err := start(opts); err != nil {
						return rep, err
					}
				}
				v.Checkpoint(l.SignedNote)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if v == nil {
		if err := start(opts); err != nil {
			return rep, err
		}
	}
	rep = v.Finish()
	switch {
	case rep.Entries > 0 && rep.Covered == 0:
		rep.Add(Problem{Code: ProblemNoCheckpoint, Detail: "no signed checkpoint covers the exported entries"})
	case rep.Entries > 0 && rep.Covered < rep.To:
		rep.Add(Problem{Code: ProblemNotCovered, Seq: rep.Covered + 1, Detail: fmt.Sprintf("entries %d–%d are not covered by a checkpoint", rep.Covered+1, rep.To)})
	}
	return rep, nil
}

// members returns the member names of a JSON object, in order, and its "type" member; duplicates are an error.
func members(raw []byte) (keys []string, typ string, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, "", errors.New("not an object")
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, "", err
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return nil, "", errors.New("duplicate or invalid member")
		}
		seen[k] = true
		keys = append(keys, k)
		var val json.RawMessage
		if err := d.Decode(&val); err != nil {
			return nil, "", err
		}
		if k == "type" {
			if err := json.Unmarshal(val, &typ); err != nil {
				return nil, "", err
			}
		}
	}
	return keys, typ, nil
}

// readLine reads one line without its newline. A line longer than MaxLineBytes is consumed and reported as
// tooLong. At the end of input it returns io.EOF with the last (unterminated) line, if any.
func readLine(br *bufio.Reader) (b []byte, tooLong bool, err error) {
	for {
		chunk, isPrefix, err := br.ReadLine()
		if len(b)+len(chunk) > MaxLineBytes {
			tooLong = true
			b = nil
		} else if !tooLong {
			b = append(b, chunk...)
		}
		if err != nil {
			return b, tooLong, err
		}
		if !isPrefix {
			return b, tooLong, nil
		}
	}
}
