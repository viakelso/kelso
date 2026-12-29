package mcpshim

// Staged files (25 Uploads): an upload tool's file field takes {"stage": "stg_…"}, a file staged at the gateway
// first. `kelso mcp` also accepts {"path": "<local file>"} there: before forwarding the call it stages the file
// itself, through the CLI's file-read rule (FileDelivery.Stage: the protected paths of kelso's own files and the
// profile's read roots), over /v1 with the CLI's token, and sends the call with the stage id in its place. The
// gateway decides and the person approves on the stage's own facts, as for any staged file.
//
// tools/list results gain the "path" alternative on every staged-file field (an object property whose "stage"
// carries the stage-id pattern, or marked x-kelso stage), so clients that check arguments against the schema accept
// it. A login without /v1 access is offered nothing and a path there is refused (file_refused, no_api_access), as for
// deliver "path".
//
// Only a field the op's schema marks as a staged file is staged: an op tool's fields are learned from tools/list,
// and a discovery tool's (kelso_op_write: op and input) from the op's schema in the /v1 catalog
// (FileDelivery.StageFields). Any other {"path": …} argument is the op's own data and goes to the gateway untouched.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/config"
)

// stagePathDoc describes the path alternative to the model.
const stagePathDoc = "Or a local file for kelso mcp to stage first: {\"path\": \"/abs/file\"} (read under the " +
	"profile's file-read rule)."

// isStageField reports whether a property schema is a staged-file field.
func isStageField(p map[string]any) bool {
	if tags, _ := p["x-kelso"].([]any); slices.Contains(tags, any("stage")) {
		return true
	}
	props, _ := p["properties"].(map[string]any)
	st, _ := props["stage"].(map[string]any)
	pat, _ := st["pattern"].(string)
	return strings.HasPrefix(pat, "^stg_")
}

// offerStagePath adds the path alternative to every staged-file field of every tool. It reports whether it changed
// anything.
func offerStagePath(tools []any) bool {
	changed := false
	for _, t := range tools {
		tool, _ := t.(map[string]any)
		schema, _ := tool["inputSchema"].(map[string]any)
		changed = offerStagePathIn(schema) || changed
		// The discovery tools carry an op's input under "input"; its schema is the op's when the tool names one.
		props, _ := schema["properties"].(map[string]any)
		in, _ := props["input"].(map[string]any)
		changed = offerStagePathIn(in) || changed
	}
	return changed
}

// stageFieldsIn returns the names of schema's staged-file fields (nil for none).
func stageFieldsIn(schema map[string]any) map[string]bool {
	props, _ := schema["properties"].(map[string]any)
	var out map[string]bool
	for k, v := range props {
		if p, _ := v.(map[string]any); p != nil && isStageField(p) {
			if out == nil {
				out = map[string]bool{}
			}
			out[k] = true
		}
	}
	return out
}

// learnStageFields records the staged-file fields of every tool of a tools/list result, before the path
// alternative is added: a tool's own arguments under its name, and its "input" (when that is an op's schema) under
// name+inputKey.
func (s *Shim) learnStageFields(tools []any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stageFields == nil {
		s.stageFields = map[string]map[string]bool{}
	}
	for _, t := range tools {
		tool, _ := t.(map[string]any)
		name, _ := tool["name"].(string)
		if name == "" {
			continue
		}
		schema, _ := tool["inputSchema"].(map[string]any)
		s.stageFields[name] = stageFieldsIn(schema)
		props, _ := schema["properties"].(map[string]any)
		in, _ := props["input"].(map[string]any)
		s.stageFields[name+inputKey] = stageFieldsIn(in)
	}
}

// inputKey suffixes a tool's name for the fields of its "input".
const inputKey = "\x00input"

// fieldsFor returns the staged-file fields of a call's arguments (in false) or of its "input" (in true). A
// discovery call names its op (args "op"): its input's fields come from the op's schema (FileDelivery.StageFields),
// asked once per op.
func (s *Shim) fieldsFor(ctx context.Context, tool string, args map[string]any, in bool) (map[string]bool, error) {
	op, _ := args["op"].(string)
	key := tool
	if in {
		key = tool + inputKey
		if op != "" && s.Files.StageFields != nil {
			key = "op " + op
		}
	}
	s.mu.Lock()
	f, ok := s.stageFields[key]
	s.mu.Unlock()
	if ok || !in || op == "" || s.Files.StageFields == nil {
		return f, nil
	}
	names, err := s.Files.StageFields(ctx, op)
	if err != nil {
		return nil, err
	}
	f = map[string]bool{}
	for _, n := range names {
		f[n] = true
	}
	s.mu.Lock()
	if s.stageFields == nil {
		s.stageFields = map[string]map[string]bool{}
	}
	s.stageFields[key] = f
	s.mu.Unlock()
	return f, nil
}

// pathOf returns the path of a value that is only {"path": …}.
func pathOf(v any) (string, bool) {
	m, _ := v.(map[string]any)
	p, ok := m["path"].(string)
	return p, ok && len(m) == 1
}

// hasPathValue reports whether holder has a value that is only {"path": …}, or a list with one: a candidate for
// staging.
func hasPathValue(holder map[string]any) bool {
	for _, v := range holder {
		if _, ok := pathOf(v); ok {
			return true
		}
		if l, ok := v.([]any); ok {
			for _, e := range l {
				if _, ok := pathOf(e); ok {
					return true
				}
			}
		}
	}
	return false
}

func offerStagePathIn(schema map[string]any) bool {
	props, _ := schema["properties"].(map[string]any)
	changed := false
	for _, v := range props {
		p, _ := v.(map[string]any)
		if p == nil || !isStageField(p) {
			continue
		}
		if items, _ := p["items"].(map[string]any); items != nil { // a list of staged files (kit.FilesField)
			p = items
		}
		fp, _ := p["properties"].(map[string]any)
		if _, ok := fp["path"]; ok {
			continue
		}
		fp["path"] = map[string]any{"type": "string", "minLength": 1, "description": stagePathDoc}
		if req, _ := p["required"].([]any); slices.Contains(req, any("stage")) {
			p["required"] = slices.DeleteFunc(slices.Clone(req), func(r any) bool { return r == "stage" })
			p["anyOf"] = []any{
				map[string]any{"required": []any{"stage"}},
				map[string]any{"required": []any{"path"}},
			}
			if len(p["required"].([]any)) == 0 {
				delete(p, "required")
			}
		}
		changed = true
	}
	return changed
}

// stagePaths stages every {"path": …} value of holder's staged-file fields (a tool's arguments, or its "input") and
// replaces it with {"stage": id}. It reports whether it changed holder; an error is the refusal to answer with.
func (s *Shim) stagePaths(ctx context.Context, holder map[string]any, fields map[string]bool) (bool, error) {
	changed := false
	for _, k := range sortedKeys(holder) {
		if !fields[k] {
			continue
		}
		if l, ok := holder[k].([]any); ok {
			for i, e := range l {
				path, ok := pathOf(e)
				if !ok {
					continue
				}
				id, err := s.stageOne(ctx, path)
				if err != nil {
					return false, err
				}
				l[i] = map[string]any{"stage": id}
				changed = true
			}
			continue
		}
		path, ok := pathOf(holder[k])
		if !ok {
			continue
		}
		id, err := s.stageOne(ctx, path)
		if err != nil {
			return false, err
		}
		holder[k] = map[string]any{"stage": id}
		changed = true
	}
	return changed, nil
}

// stageOne stages one local file through FileDelivery.Stage, refusing when this login can't.
func (s *Shim) stageOne(ctx context.Context, path string) (string, error) {
	if s.Files.Stage == nil {
		return "", config.Refused(config.ReasonNoAPIAccess, "this kelso mcp can't stage local files; "+
			"stage the file first (kelso file stage) and pass {\"stage\": \"stg_…\"}")
	}
	if err := s.Files.available(ctx); err != nil {
		return "", config.Refused(config.ReasonNoAPIAccess, "a local path needs this login's /v1 access, "+
			"which it doesn't have (an MCP-only agent token); stage the file elsewhere and pass its stage id")
	}
	return s.Files.Stage(ctx, path)
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// rewriteParams re-encodes msg with params replaced.
func rewriteParams(msg []byte, params map[string]any) ([]byte, error) {
	var full map[string]any
	if err := decode(msg, &full); err != nil {
		return nil, err
	}
	full["params"] = params
	return json.Marshal(full)
}

// learnTools records the staged-file fields of a tools/list response's tools.
func (s *Shim) learnTools(b []byte) {
	var msg struct {
		Result struct {
			Tools []any `json:"tools"`
		} `json:"result"`
	}
	if decode(b, &msg) == nil && len(msg.Result.Tools) > 0 {
		s.learnStageFields(msg.Result.Tools)
	}
}
