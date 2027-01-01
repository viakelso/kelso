package mcpclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/manifest"
)

// StatelessVersion is the MCP version without sessions: each request names its version, and what the client can do,
// in _meta and in headers (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
const StatelessVersion = "2026-07-28"

// Headers of a stateless request. A server refuses a request whose headers don't say what its body says.
const (
	headerMethod = "Mcp-Method"
	headerName   = "Mcp-Name"
	headerParam  = "Mcp-Param-"
)

const (
	metaPrefix             = "io.modelcontextprotocol/"
	codeUnsupportedVersion = -32022
	resultInputRequired    = "input_required"
	maxExactInt            = 1<<53 - 1
)

// AnswerInputRequired is the member of CallTool's answer that says the server asked a question instead of finishing
// the call. The client writes it, never the server, whose own words stand under result, error or a question's message.
const AnswerInputRequired = "input_required"

// question is what CallTool passes on of one thing a server asked for. Only Message is the server's text, which the
// gateway marks; Method and Mode are words of this package, so nothing of the server's gets out unmarked. The address of
// a url question and the server's requestState stay out: with them an agent could answer in the person's place.
type question struct {
	Method  string `json:"method"`
	Mode    string `json:"mode,omitempty"`
	Message string `json:"message,omitempty"`
}

// initializeRejected allows a strict legacy server to reject an unfamiliar version offer before the compatibility
// offer. Authentication errors, outages and malformed answers do not trigger another handshake.
func initializeRejected(m *message, err error) bool {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Status == http.StatusBadRequest || e.Status == http.StatusNotFound
	}
	return err == nil && m.Error != nil
}

// discover probes the modern era first. known identifies a modern answer with either a usable version or a refusal
// that must stand. A legacy-only endpoint falls back to its ordinary initialize handshake.
func (s *Session) discover(ctx context.Context) (info Info, known bool, err error) {
	s.version, s.stateless = StatelessVersion, true
	unsupported := &Error{Sent: true, Reason: "protocol version not supported"}
	// Only an actual response can identify an older server. A transport failure, or a reply requiring access or
	// rate recovery, stands without another request. Retain the response locally to recognize modern protocol words
	// even when an endpoint uses an unexpected HTTP status.
	transport := s.t
	var response *Response
	s.t = func(ctx context.Context, request Request) (*Response, error) {
		reply, err := transport(ctx, request)
		if err == nil {
			response = reply
		}
		return reply, err
	}
	defer func() { s.t = transport }()
	m, _, err := s.request(ctx, "server/discover", map[string]any{}, false)
	if err != nil {
		if response == nil || response.Status == http.StatusUnauthorized || response.Status == http.StatusForbidden || response.Status == http.StatusTooManyRequests || s.Budget > 0 && s.used > s.Budget {
			return Info{}, false, err
		}
		if clearModernProbe(response, s.next) {
			return Info{}, true, err
		}
		return Info{}, false, nil
	}
	if m.Error != nil {
		failure := rpcFailure("server/discover refused", m.Error, m.status)
		if failure.Code == codeUnsupportedVersion {
			var data struct {
				Data struct {
					Supported []string `json:"supported"`
				} `json:"data"`
			}
			if json.Unmarshal(m.Error, &data) == nil && supportsLegacy(data.Data.Supported) {
				return Info{}, false, nil
			}
			return Info{}, true, unsupported
		}
		if failure.Code == -32020 || failure.Code == -32021 {
			return Info{}, true, failure
		}
		return Info{}, false, nil
	}

	var res struct {
		Versions []string `json:"supportedVersions"`
		Meta     map[string]struct {
			Name string `json:"name"`
		} `json:"_meta"`
	}
	if json.Unmarshal(m.Result, &res) != nil || len(res.Versions) == 0 {
		return Info{}, false, nil
	}
	if !slices.Contains(res.Versions, StatelessVersion) {
		if supportsLegacy(res.Versions) {
			return Info{}, false, nil
		}
		return Info{}, true, unsupported
	}
	return Info{ProtocolVersion: StatelessVersion, ServerName: res.Meta[metaPrefix+"serverInfo"].Name}, true, nil
}

func clearModernProbe(response *Response, id int) bool {
	message, err := answer(response, id)
	if err != nil {
		return false
	}
	if message.Error != nil {
		failure := rpcFailure("server/discover refused", message.Error, response.Status)
		if failure.Code == codeUnsupportedVersion {
			var data struct {
				Data struct {
					Supported []string `json:"supported"`
				} `json:"data"`
			}
			return json.Unmarshal(message.Error, &data) != nil || !supportsLegacy(data.Data.Supported)
		}
		return failure.Code == -32020 || failure.Code == -32021
	}

	var result struct {
		Versions []string `json:"supportedVersions"`
	}
	return json.Unmarshal(message.Result, &result) == nil && len(result.Versions) > 0 && (slices.Contains(result.Versions, StatelessVersion) || !supportsLegacy(result.Versions))
}

func supportsLegacy(versions []string) bool {
	for _, version := range versions {
		if slices.Contains(supported, version) {
			return true
		}
	}
	return false
}

// meta is the _meta of a stateless request. Ordinary callers declare no answering capability.
func (s *Session) meta() map[string]any {
	capabilities := map[string]any{}
	if s.confirmation != nil {
		capabilities["elicitation"] = map[string]any{"form": map[string]any{}}
	}
	return map[string]any{
		metaPrefix + "protocolVersion":    s.version,
		metaPrefix + "clientInfo":         s.client,
		metaPrefix + "clientCapabilities": capabilities,
	}
}

// resultType is the type of a stateless server's result; without one it is complete.
func resultType(result json.RawMessage) (string, error) {
	var r map[string]json.RawMessage
	if json.Unmarshal(result, &r) != nil || r == nil {
		return "", &Error{Sent: true, Reason: "result is not an object"}
	}
	raw, ok := r["resultType"]
	if !ok {
		return "complete", nil
	}
	var t string
	if json.Unmarshal(raw, &t) != nil || t != "complete" && t != resultInputRequired {
		return "", &Error{Sent: true, Reason: "result type not supported"}
	}
	return t, nil
}

// asked reads one request of an input_required result. One that isn't a question to the person as the specification
// has it is only named unsupported.
func asked(raw json.RawMessage) question {
	var r struct {
		Method string `json:"method"`
		Params struct {
			Mode    *string `json:"mode"`
			Message string  `json:"message"`
		} `json:"params"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Method != "elicitation/create" {
		return question{Method: "unsupported"}
	}
	switch {
	case r.Params.Mode == nil || *r.Params.Mode == "form":
		return question{Method: "elicitation/create", Mode: "form", Message: r.Params.Message}
	case *r.Params.Mode == "url":
		return question{Method: "elicitation/create", Mode: "url", Message: r.Params.Message}
	}
	return question{Method: "unsupported"}
}

// questions reads what an input_required result asks for, in the order of the server's keys.
func questions(result json.RawMessage) (json.RawMessage, error) {
	var r struct {
		Requests map[string]json.RawMessage `json:"inputRequests"`
	}
	if json.Unmarshal(result, &r) != nil {
		return nil, &Error{Sent: true, Reason: "input_required answer"}
	}
	qs := []question{}
	for _, k := range slices.Sorted(maps.Keys(r.Requests)) {
		qs = append(qs, asked(r.Requests[k]))
	}
	b, err := json.Marshal(map[string]any{"questions": qs})
	if err != nil {
		return nil, &Error{Sent: true, Reason: "input_required answer"}
	}
	return b, nil
}

// mirrored is a tool argument that the tool's definition wants repeated in a header (x-mcp-header).
type mirrored struct {
	header string
	path   []string
}

var errMirror = errors.New("mcp: invalid x-mcp-header")

// mirroredArgs returns the arguments a tool definition wants in headers. The specification has a client drop a tool
// with an annotation it can't follow: an unusable name, one used twice, another type than string, integer or boolean,
// or a place that isn't reached through properties alone.
func mirroredArgs(def json.RawMessage) ([]mirrored, error) {
	var d struct {
		InputSchema any `json:"inputSchema"`
	}
	if err := json.Unmarshal(def, &d); err != nil {
		return nil, errMirror
	}
	var out []mirrored
	seen := map[string]bool{}
	var walk func(node any, path []string, reachable bool) error
	walk = func(node any, path []string, reachable bool) error {
		if list, ok := node.([]any); ok {
			for _, n := range list {
				if err := walk(n, nil, false); err != nil {
					return err
				}
			}
			return nil
		}
		schema, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		if a, ok := schema["x-mcp-header"]; ok {
			name, _ := a.(string)
			lower := strings.ToLower(name)
			if !reachable || len(path) == 0 || !headerToken(name) || seen[lower] || !mirrorable(schema["type"]) {
				return errMirror
			}
			seen[lower] = true
			out = append(out, mirrored{header: headerParam + name, path: path})
		}
		for k, v := range schema {
			switch k {
			case "default", "const", "enum", "examples", "dependentRequired", "x-mcp-header":
				continue // values, not schemas
			case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies":
				named, _ := v.(map[string]any) // its keys are names, so one called x-mcp-header is no annotation
				for name, child := range named {
					if err := walk(child, append(slices.Clone(path), name), reachable && k == "properties"); err != nil {
						return err
					}
				}
			default:
				if err := walk(v, nil, false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(d.InputSchema, nil, true); err != nil {
		return nil, err
	}
	return out, nil
}

func mirrorable(t any) bool { return t == "string" || t == "integer" || t == "boolean" }

func headerToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", r)
	})
}

// keepTools drops the tools a stateless client must not offer and remembers which arguments the others want in headers.
func (s *Session) keepTools(tools []json.RawMessage) []json.RawMessage {
	return slices.DeleteFunc(tools, func(t json.RawMessage) bool {
		def, name, err := manifest.ToolDefinition(t)
		if err != nil {
			return true // it has no hash, so nobody can pin or call it
		}
		m, err := mirroredArgs(def)
		if err != nil {
			s.Dropped = append(s.Dropped, name)
			return true
		}
		s.mirror[name] = m
		return false
	})
}

// callHeaders are the headers a stateless tools/call repeats from its body.
func (s *Session) callHeaders(tool string, args json.RawMessage) (http.Header, error) {
	h := http.Header{}
	h.Set(headerName, headerValue(tool))
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, &Error{Reason: "arguments"}
	}
	for _, m := range s.mirror[tool] {
		v := root
		for _, k := range m.path {
			o, _ := v.(map[string]any)
			v = o[k]
		}
		switch x := v.(type) {
		case string:
			h.Set(m.header, headerValue(x))
		case bool:
			h.Set(m.header, strconv.FormatBool(x))
		case json.Number:
			h.Set(m.header, decimal(x))
		}
	}
	return h, nil
}

// decimal writes an integer as digits, however the arguments spell it (1e3, 42.0).
func decimal(n json.Number) string {
	if f, err := n.Float64(); err == nil && f >= -maxExactInt && f <= maxExactInt && f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return n.String()
}

// headerValue encodes what a header can't carry as it is: anything but printable ASCII, spaces at the ends, and text
// that already looks encoded.
func headerValue(s string) string {
	plain := strings.Trim(s, " \t") == s && (!strings.HasPrefix(s, "=?base64?") || !strings.HasSuffix(s, "?="))
	for i := 0; plain && i < len(s); i++ {
		plain = s[i] >= 0x20 && s[i] <= 0x7e
	}
	if plain {
		return s
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}
