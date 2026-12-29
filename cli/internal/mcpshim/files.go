package mcpshim

// deliver "path" (25 Local paths): `kelso mcp` accepts deliver "path" on download tools, which the gateway doesn't
// know. The shim opens the first write root before forwarding, asks the gateway for deliver "handle" instead,
// fetches the handle the result names with the CLI's own token, writes it like `--out <first root>/`, and answers
// with the result rewritten: content.deliver "path", content.path and content.sha256, no URL. The agent reads the
// file with its own tools; the gateway raised the session's taint when it delivered the bytes.
//
// tools/list results gain "path" in the deliver enum of every tool that offers "handle", so clients that check
// arguments against the schema accept it. A refused target (Windows: file_refused, reason platform) is a JSON-RPC
// error before anything is sent. A login that can't fetch handles (no /v1 access, FileDelivery.Check) is neither
// offered "path" nor accepted with it: such a call is answered file_refused, reason no_api_access.
//
// A directory target never refuses a taken name (config.Target picks "name (n).ext"), so a fetch that started is
// not lost over a name; when a fetch fails anyway, the error's data carries the handle, which the agent can still
// use (deliver handle, `kelso files fetch`) while it lives.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
)

// DeliverPath is the deliver value only the CLI and kelso mcp know.
const DeliverPath = "path"

// FileDelivery makes the shim accept deliver "path" and, with Stage, local files for staged-file fields. Open and
// Fetch are required.
type FileDelivery struct {
	// Open opens the default target: the first write root, as a directory (the service names the file).
	Open func() (*config.Target, error)
	// Fetch fetches GET /v1/files/{handle} with the CLI's token for the /v1 resource and writes it to the target.
	Fetch func(ctx context.Context, handle string, tg *config.Target) (config.Saved, error)
	// Stage, when set, stages a local file for a staged-file field through the CLI's file-read rule and returns the
	// stage id (stage.go).
	Stage func(ctx context.Context, path string) (string, error)
	// StageFields, when set, returns the staged-file fields of an op's input (its schema in the /v1 catalog), for
	// the discovery tools that name the op in their arguments (stage.go).
	StageFields func(ctx context.Context, op string) ([]string, error)
	// Check, when set, reports whether this login can fetch handles at all. An error wrapping ErrFilesUnavailable is
	// final for the shim's life; any other is asked again next time.
	Check func(ctx context.Context) error

	mu      sync.Mutex
	checked bool
	err     error
}

// ErrFilesUnavailable marks a login that can't fetch handles (no /v1 access).
var ErrFilesUnavailable = errors.New("mcpshim: this login can't fetch file handles")

// available runs Check once to a final answer.
func (f *FileDelivery) available(ctx context.Context) error {
	if f.Check == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.checked {
		return f.err
	}
	err := f.Check(ctx)
	if err == nil || errors.Is(err, ErrFilesUnavailable) {
		f.checked, f.err = true, err
	}
	return err
}

// pathCall is a tools/call that asked for deliver "path".
type pathCall struct {
	ctx    context.Context
	target *config.Target
}

func (p *pathCall) close() {
	if p != nil && p.target != nil {
		_ = p.target.Close()
	}
}

// pathRequest rewrites a tools/call with deliver "path" to deliver "handle" and opens its target, and stages the
// local files of staged-file fields (stage.go). done reports that the shim answered the request itself (a refused
// target or file).
func (s *Shim) pathRequest(ctx context.Context, msg []byte, env envelope) (_ []byte, _ envelope, done bool) {
	if env.Method == "tools/list" {
		env.file = &pathCall{ctx: ctx}
		return msg, env, false
	}
	if env.Method != "tools/call" {
		return msg, env, false
	}
	var params map[string]any
	if decode(env.Params, &params) != nil {
		return msg, env, false
	}
	args, _ := params["arguments"].(map[string]any)
	in, _ := args["input"].(map[string]any) // the discovery tools carry the op's input under input
	tool, _ := params["name"].(string)
	staged := false
	for i, h := range []map[string]any{args, in} {
		if !hasPathValue(h) {
			continue
		}
		fields, err := s.fieldsFor(ctx, tool, args, i == 1)
		if err != nil {
			s.fileError(env, err, "")
			return nil, env, true
		}
		changed, err := s.stagePaths(ctx, h, fields)
		if err != nil {
			s.fileError(env, err, "")
			return nil, env, true
		}
		staged = staged || changed
	}
	holder := args
	if holder["deliver"] != DeliverPath {
		if in["deliver"] != DeliverPath {
			if !staged {
				return msg, env, false
			}
			out, err := rewriteParams(msg, params)
			if err != nil {
				s.writeError(env.ID, CodeInvalidRequest, "invalid request", nil)
				return nil, env, true
			}
			return out, env, false
		}
		holder = in
	}
	if err := s.Files.available(ctx); err != nil {
		s.fileError(env, config.Refused(config.ReasonNoAPIAccess, "deliver path needs this login's /v1 access, "+
			"which it doesn't have (an MCP-only agent token); ask for deliver handle instead"), "")
		return nil, env, true
	}
	tg, err := s.Files.Open()
	if err != nil {
		s.fileError(env, err, "")
		return nil, env, true
	}
	holder["deliver"] = "handle"
	out, err := rewriteParams(msg, params)
	if err != nil {
		_ = tg.Close()
		s.writeError(env.ID, CodeInvalidRequest, "invalid request", nil)
		return nil, env, true
	}
	env.file = &pathCall{ctx: ctx, target: tg}
	return out, env, false
}

// fileResponse rewrites the gateway's response to env's request when the shim changed the request: a tools/list
// result offers deliver "path", and a path call's handle is fetched and written. It returns the message to write.
func (s *Shim) fileResponse(env envelope, b []byte) []byte {
	switch {
	case env.Method == "tools/list":
		s.learnTools(b)
		if env.file == nil || s.Files.available(env.file.ctx) != nil {
			return b
		}
		return offerPath(b, s.Files.Stage != nil)
	case env.file != nil && env.file.target != nil:
		return s.deliverPath(env, b)
	}
	return b
}

// offerPath adds "path" to every deliver enum that has "handle", and, when stage is set, the path alternative to
// every staged-file field.
func offerPath(b []byte, stage bool) []byte {
	var msg map[string]any
	if decode(b, &msg) != nil {
		return b
	}
	res, _ := msg["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	changed := stage && offerStagePath(tools)
	for _, t := range tools {
		tool, _ := t.(map[string]any)
		schema, _ := tool["inputSchema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		d, _ := props["deliver"].(map[string]any)
		enum, _ := d["enum"].([]any)
		if slices.Contains(enum, any("handle")) && !slices.Contains(enum, any(DeliverPath)) {
			d["enum"] = append(enum, DeliverPath)
			changed = true
		}
	}
	if !changed {
		return b
	}
	out, err := marshal(msg)
	if err != nil {
		return b
	}
	return out
}

// deliverPath fetches the handle of a successful download result and answers with the path instead.
func (s *Shim) deliverPath(env envelope, b []byte) []byte {
	var msg map[string]any
	if decode(b, &msg) != nil {
		return b
	}
	res, _ := msg["result"].(map[string]any)
	if res == nil || res["isError"] == true {
		return b
	}
	sc, _ := res["structuredContent"].(map[string]any)
	data, _ := sc["data"].(map[string]any)
	content, _ := data["content"].(map[string]any)
	h, _ := content["handle"].(string)
	if content["deliver"] != "handle" || !config.ValidHandle(h) {
		return b // held for approval, metadata only, or not a file result: the agent sees it as it is
	}
	saved, err := s.Files.Fetch(env.file.ctx, h, env.file.target)
	if err != nil {
		return s.fileErrorMessage(env, err, h)
	}
	data["content"] = output.SavedContent(content, saved.Path, saved.SHA256Hex(), saved.Untrusted)
	text, err := marshal(sc)
	if err != nil {
		return b
	}
	res["content"] = []any{map[string]any{"type": "text", "text": string(text)}}
	out, err := marshal(msg)
	if err != nil {
		return b
	}
	return out
}

func (s *Shim) fileError(env envelope, err error, handle string) {
	s.writeLine(s.fileErrorMessage(env, err, handle))
}

// fileErrorMessage is the JSON-RPC error for a refused target or a failed fetch, with the problem as data, and the
// handle when the call returned one.
func (s *Shim) fileErrorMessage(env envelope, err error, handle string) []byte {
	var p *kelso.Problem
	data := map[string]any{"code": "client_error"}
	msg := "kelso mcp could not write the file"
	if errors.As(err, &p) {
		data = map[string]any{"code": p.Code, "problem": p}
		if p.Title != "" {
			msg = "kelso mcp could not write the file: " + p.Title
		}
	}
	if handle != "" {
		data["handle"] = handle
	}
	id := env.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   any             `json:"error"`
	}{"2.0", id, map[string]any{"code": CodeGateway, "message": msg, "data": data}})
	return out
}

// decode unmarshals keeping numbers as written.
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}
