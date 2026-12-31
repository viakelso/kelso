package files

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
)

// Screening of delivered file content (25 Text-like files go through the pipeline). A text-like file's content is
// one free-text field, content.text, with the uploader as its author (file.author), so source trust, data rules,
// locks, detectors, markers, withholding and injection screening apply exactly as to an issue comment. The download
// op's content map declares both fields; the screen sees
//
//	{"file": {"name": "<name>", "author": "<uploader>"}, "content": {"text": "<the decoded file>"},
//	 "target": {"<target field>": ["<canonical value>"]}}
//
// Binary content is not screened; up to FileScreenMax its printable runs are scanned with the secret, OTP and auth-link
// detectors, and a hit withholds the whole file.

// Screener is the content pipeline's screening of an op output (*pipeline.Pipeline).
type Screener interface {
	ScreenItems(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef, items json.RawMessage,
		opts pipeline.ScreenOpts) (pipeline.Screened, error)
}

// Withhold reasons of whole files.
const (
	ReasonFileUnfiltered = "file-unfiltered" // a text-like file over FileScreenMax: it can't be filtered
	ReasonFileFiltered   = "file-filtered"   // a file classed binary that screening would change, or whose printable runs hold a secret
)

// residualKinds are the detectors run over a binary file's printable runs.
var residualKinds = []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink, screen.KindKelsoToken}

// screenDoc is what a text-like file is screened as.
type screenDoc struct {
	File    screenFile          `json:"file"`
	Content screenContent       `json:"content"`
	Target  map[string][]string `json:"target,omitempty"` // as kit.FileResult.Target, for scoped data rules
}

type screenFile struct {
	Name   string `json:"name,omitempty"`
	Author string `json:"author,omitempty"`
}

type screenContent struct {
	Text string `json:"text"`
}

// screenText decodes a text-like file for screening: a binary magic in front of the text (%PDF-, NULs) is kept as
// text the screen also sees, the rest decodes under its byte order mark (DecodeText).
func screenText(b []byte) string {
	n := magicPrefix(b)
	if n == 0 {
		return DecodeText(b)
	}
	return strings.ToValidUTF8(string(b[:n]), "�") + DecodeText(b[n:])
}

// fileScreen is a text-like file's screening.
type fileScreen struct {
	out     pipeline.Screened
	changed bool   // screening removed, masked or withheld something in the content
	dropped bool   // the content field is gone from the output (the filter replaced it, or the result, whole)
	text    string // the screened content.text (with any delimiters the pipeline adds)
}

// screenFileText runs the pipeline over a text-like file's bytes for d's requester. The session is raised by the
// screen (TaintTracker.Observe) before this returns.
func screenFileText(ctx context.Context, s Screener, d core.FileDelivery, session core.SessionRef, b []byte, delimit bool) (fileScreen, error) {
	doc := screenDoc{File: screenFile{Name: d.Meta.Name, Author: d.Meta.Author}, Content: screenContent{Text: screenText(b)},
		Target: d.Targets}
	items, err := json.Marshal(doc)
	if err != nil {
		return fileScreen{}, kelso.Wrap(problem.Internal, err, "file screening")
	}
	out, err := s.ScreenItems(ctx, d.Principal, session, d.Def, items, pipeline.ScreenOpts{NoDelimit: !delimit})
	if err != nil {
		return fileScreen{}, err
	}
	fs := fileScreen{out: out, changed: screeningChanged(out, "content")}
	var got struct {
		Content struct {
			Text *string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(out.Output, &got); err != nil || got.Content.Text == nil {
		fs.changed, fs.dropped = true, true
	} else {
		fs.text = *got.Content.Text
	}
	return fs, nil
}

// screeningChanged reports whether the screening changed anything under the field path prefix (dotted, as the
// screening block names fields) or the whole document (path ""):
// an action that removes, masks or withholds, an item or field action, an escaped marker or a withheld value.
// Flags and keeps change nothing; an injection verdict alone changes nothing (it raises the taint).
func screeningChanged(out pipeline.Screened, prefix string) bool {
	if out.Screening.EscapedMarkers > 0 {
		return true
	}
	for _, f := range out.Screening.Fields {
		if f.Path != "" && !strings.HasPrefix(f.Path, prefix) {
			continue
		}
		if changes(f.Action) || f.ID != "" {
			return true
		}
		for _, a := range f.Actions {
			if a.Count > 0 && changes(a.Action) {
				return true
			}
		}
	}
	for _, w := range out.Withheld {
		if w.Path == "" || strings.HasPrefix(w.Path, prefix) {
			return true
		}
	}
	return false
}

func changes(a screen.Action) bool {
	switch a {
	case "", screen.ActionFlag, screen.ActionKeep:
		return false
	}
	return true
}

// residue is what a binary file's printable runs hold.
type residue struct {
	sensitive bool // a secret, an OTP or an auth link
	never     bool // one of kelso's own tokens, or the scan was cancelled and nobody knows: withheld whatever the policy says
}

// withholds reports whether the file is withheld, let being whether the connection lets sensitive text through.
func (r residue) withholds(let bool) bool { return r.never || r.sensitive && !let }

// residueOf scans b's printable runs; issuer is the gateway's own (detectors.KelsoTokens).
func residueOf(ctx context.Context, b []byte, issuer string) residue {
	var out residue
	for _, run := range PrintableRuns(b) {
		if !utf8.ValidString(run) {
			run = strings.ToValidUTF8(run, "�")
		}
		spans, err := detectors.DetectContext(ctx, run, residualKinds, issuer)
		if err != nil || slices.ContainsFunc(spans, func(s detectors.Span) bool { return s.Kind == screen.KindKelsoToken }) {
			return residue{never: true}
		}
		out.sensitive = out.sensitive || len(spans) > 0
	}
	return out
}

// letThrough reports whether the screen marked sensitive text in the content that it let through.
func letThrough(out pipeline.Screened) bool {
	sensitive := []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}
	return slices.ContainsFunc(out.Screening.Fields, func(f screen.FieldScreening) bool {
		return strings.HasPrefix(f.Path, "content") && slices.ContainsFunc(f.Actions, func(a screen.ActionReport) bool {
			return a.Action == screen.ActionFlag && slices.Contains(sensitive, a.Kind)
		})
	})
}
