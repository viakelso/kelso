package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/markers"
)

// kindReadNotAllowed is the kind screening reports for a field leftOut keeps back.
const kindReadNotAllowed = "read_not_allowed"

// answerRead is the id of the read that the answer to a raw write or a remote tool's write is decided as: a read of the
// connection, of no op in particular.
const answerRead = "kelso.answer.read"

// leftOut is what a write's answer doesn't show because the policy doesn't allow the read that shows it.
type leftOut struct {
	reads  []string // the reads that aren't allowed
	rules  []string // the rules that don't allow them
	paths  []string // the fields, as screening names them; "" is the whole answer
	failed bool     // the service reported errors in a part that is left out
	why    string   // why they aren't allowed, when it is no rule of kelso's
}

// answerReads are the reads that show what the call's answer holds beside what the call was decided as: for an op the item
// it answers with (core.OpDef.AnswersWith), for any other write a read of the connection, and for a raw request the items
// the service's answer can show (core.RawRequest.Answers).
func (r *run) answerReads(raw *core.RawRequest) []core.OpRef {
	if r.desc.Tier == core.TierOp {
		if r.def.AnswersWith == nil {
			return nil
		}
		return []core.OpRef{*r.def.AnswersWith}
	}
	if r.desc.Op == nil {
		return nil
	}
	var reads []core.OpRef
	if r.desc.Op.Kind != manifest.KindRead {
		reads = append(reads, core.OpRef{ID: answerRead, Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
			Flow: []string{}, Wire: manifest.WireSingle, ClassifiedBy: manifest.ByPattern})
	}
	if raw != nil {
		reads = append(reads, raw.Answers...)
	}
	return reads
}

// leaveOut decides the reads of an answer (answerReads) on the call's own descriptor and, unless the policy allows
// them outright, returns the answer without the item: an op's keeps the fields KeepAnswer names, a raw request's or a
// remote tool's only the outcome. An ask counts as not allowed: the call has run, and nobody was asked about that read.
// It decides with the policy as it is now, also for a call approved earlier. What an app's ceiling lets be read counts too,
// but not its list of operations: the caller has called one that is on it.
//
// The fields go before the screening, which so neither raises the session's taint nor stores a value for release on
// their account; mark puts the markers in after it, since it escapes markers in text.
func (r *run) leaveOut(ctx context.Context, out json.RawMessage, raw *core.RawRequest) (json.RawMessage, *leftOut) {
	left := &leftOut{}
	for _, read := range r.answerReads(raw) {
		d := asRead(r.desc, read)
		d.Now = r.p.cfg.Clock.Now()
		dec := r.p.cfg.Policy.Decide(ctx, d, core.DecisionContext{})
		if dec.Outcome == core.OutcomeAllow {
			r.shown = append(r.shown, read)
			continue
		}
		left.reads = append(left.reads, read.ID)
		for _, rule := range dec.Rules {
			if !slices.Contains(left.rules, rule) {
				left.rules = append(left.rules, rule)
			}
		}
	}
	if len(left.reads) == 0 {
		return out, nil
	}
	whole := func() (json.RawMessage, *leftOut) {
		left.paths = []string{""}
		return json.RawMessage("null"), left
	}
	var doc map[string]any
	dc := json.NewDecoder(bytes.NewReader(out))
	dc.UseNumber()
	if err := dc.Decode(&doc); err != nil || doc == nil {
		return whole()
	}
	switch r.desc.Tier {
	case core.TierOp:
		left.prune(doc, "", r.def.KeepAnswer)
	case core.TierMCP:
		doc = left.toolOutcome(doc)
	default:
		doc = left.rawOutcome(doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return whole()
	}
	return b, left
}

// asRead is the call d as read, one of the reads that its answer holds. The token's list of operations says what may be called,
// and the caller has called one that is on it, so it doesn't count for what the answer shows. For GraphQL it does: there the
// caller chooses what the answer shows, and it can be anything that the changed item leads to. The list of the app's ceiling
// is left aside in the same way; for GraphQL the ceiling has a door and no list.
func asRead(d core.Descriptor, read core.OpRef) core.Descriptor {
	d.Op = &read
	d.Principal.Ceiling = d.Principal.Ceiling.Including(read.ID)
	if d.Tier != core.TierGraphQL {
		d.Principal.Constraints.Ops = nil
	}
	if d.MCP != nil {
		ref := *d.MCP
		ref.Class = manifest.KindRead
		d.MCP = &ref
	}
	return d
}

// withoutContent is the response of a kept write whose reader may no longer have what the service answered (no): how it ended,
// and of a raw request how the service answered.
func (e resultEntry) withoutContent(no error) CallResponse {
	left := &leftOut{failed: e.failed}
	if ke := asKelso(no); ke.Code == problem.ProviderRule {
		left.rules, left.why = []string{string(ke.Code)}, ke.Detail
	} else if ke.Rule != "" {
		left.rules = []string{ke.Rule}
	}
	scr := Screened{}
	var doc map[string]any
	dc := json.NewDecoder(bytes.NewReader(e.resp.Output))
	dc.UseNumber()
	if isRaw(e.desc.Tier) && dc.Decode(&doc) == nil && doc != nil {
		scr.Output, _ = json.Marshal(left.rawOutcome(doc))
	} else {
		left.paths = []string{""}
	}
	left.mark(&scr)
	resp := e.resp
	resp.Output, resp.Screening = scr.Output, nil
	if len(left.paths) > 0 {
		resp.Screening = &scr.Screening
	}
	return resp
}

// rawOutcome keeps of a raw response (opruntime.RawResponse) its HTTP status.
func (l *leftOut) rawOutcome(doc map[string]any) map[string]any {
	kept := map[string]any{"status": doc["status"]}
	for k, v := range doc {
		if k != "status" && k != "content_type" && v != nil {
			l.paths = []string{"body"}
		}
	}
	if body, ok := doc["body"].(map[string]any); ok { // GraphQL reports a failure with status 200
		errs, _ := body["errors"].([]any)
		l.failed = l.failed || len(errs) > 0
	}
	return kept
}

// toolOutcome keeps of a remote tool's answer whether it is an error or a question, and the error's code.
func (l *leftOut) toolOutcome(doc map[string]any) map[string]any {
	kept := map[string]any{}
	if res, ok := doc["result"].(map[string]any); ok {
		in := map[string]any{}
		if failed, ok := res["isError"].(bool); ok {
			in["isError"] = failed
		}
		kept["result"] = in
		if len(res) > len(in) {
			l.paths = append(l.paths, "result.content")
		}
	}
	if e, ok := doc["error"].(map[string]any); ok {
		in := map[string]any{}
		if code, ok := e["code"].(json.Number); ok {
			in["code"] = code
		}
		kept["error"] = in
		l.paths = append(l.paths, "error.message")
	} else if e, has := doc["error"]; has && e != nil {
		kept["error"] = map[string]any{}
		l.paths = append(l.paths, "error.message")
	}
	if _, asked := doc["input_required"].(map[string]any); asked {
		kept["input_required"] = map[string]any{}
		l.paths = append(l.paths, "input_required.questions")
	}
	if len(kept) == 0 {
		l.paths = []string{""}
	}
	return kept
}

// prune removes from o, which lies at prefix, what keep doesn't name, and records it. A kept path that leads into a list
// holds for each of its objects; the list keeps its length.
func (l *leftOut) prune(o map[string]any, prefix string, keep []string) {
	names := make([]string, 0, len(o))
	for k := range o {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		at := prefix + k
		if slices.Contains(keep, strings.ReplaceAll(at, "[*]", "")) {
			continue
		}
		if slices.ContainsFunc(keep, func(p string) bool { return strings.HasPrefix(p, strings.ReplaceAll(at, "[*]", "")+".") }) {
			if in, ok := o[k].(map[string]any); ok {
				l.prune(in, at+".", keep)
				continue
			}
			if list, ok := o[k].([]any); ok && !slices.ContainsFunc(list, func(v any) bool { _, is := v.(map[string]any); return !is }) {
				for _, v := range list {
					l.prune(v.(map[string]any), at+"[*].", keep)
				}
				continue
			}
		}
		delete(o, k)
		if !slices.Contains(l.paths, at) {
			l.paths = append(l.paths, at)
		}
	}
}

// putMarker puts the marker at the path names below v, in every object of a list. What isn't there anymore has been replaced
// by a marker of the screening's own.
func putMarker(v any, names []string) {
	o, ok := v.(map[string]any)
	if !ok {
		return
	}
	name, list := strings.CutSuffix(names[0], "[*]")
	switch {
	case len(names) == 1:
		o[name] = markers.ReadNotAllowed
	case list:
		in, _ := o[name].([]any)
		for _, e := range in {
			putMarker(e, names[1:])
		}
	default:
		putMarker(o[name], names[1:])
	}
}

// mark puts a marker where each field was and reports it in the screening block, with the rule: what the API, MCP and the
// command line show of withheld content.
func (l *leftOut) mark(scr *Screened) {
	if len(l.paths) == 0 {
		return
	}
	var doc map[string]any
	dc := json.NewDecoder(bytes.NewReader(scr.Output))
	dc.UseNumber()
	if l.paths[0] == "" || dc.Decode(&doc) != nil || doc == nil {
		l.paths = []string{""}
		scr.Output = json.RawMessage(`"` + markers.ReadNotAllowed + `"`)
	} else {
		for _, p := range l.paths {
			putMarker(doc, strings.Split(p, "."))
		}
		b, err := json.Marshal(doc)
		if err != nil {
			b = json.RawMessage(`"` + markers.ReadNotAllowed + `"`)
		}
		scr.Output = b
	}
	rule := strings.Join(l.rules, ", ")
	for _, p := range l.paths {
		scr.Screening.Fields = append(scr.Screening.Fields, screen.FieldScreening{Path: p, Action: screen.ActionWithhold,
			Actions: []screen.ActionReport{{Kind: kindReadNotAllowed, Action: screen.ActionWithhold, Count: 1, Rule: rule}}})
	}
	scr.Markers += len(l.paths)
	note := "Fields marked " + markers.ReadNotAllowed + " are left out of the answer"
	switch {
	case l.why != "":
		note += ": " + l.why
	case rule != "":
		note += ", because reading them isn't allowed without asking (" + rule + ")"
	default:
		note += ", because reading them isn't allowed without asking"
	}
	note += "."
	if l.failed {
		note += " The service reported errors in what is left out."
	}
	if scr.Screening.Note != "" {
		note = scr.Screening.Note + " " + note
	}
	scr.Screening.Note = note
}
