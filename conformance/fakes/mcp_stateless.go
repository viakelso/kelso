package fakes

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// MCPStateless is the MCP version without sessions.
const MCPStateless = "2026-07-28"

// Error codes of that version.
const (
	mcpHeaderMismatch     = -32020
	mcpMissingCapability  = -32021
	mcpUnsupportedVersion = -32022
)

// SetStateless makes the server speak MCPStateless and nothing older: it knows no initialize and no session, and
// refuses a request that doesn't carry its version and capabilities in _meta, or whose headers differ from its body.
func (s *MCPServer) SetStateless() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateless = true
}

func (s *MCPServer) isStateless() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateless
}

func (s *MCPServer) serveStateless(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JSONRPC != "2.0" || req.ID == nil {
		http.Error(w, "bad message", http.StatusBadRequest)
		return
	}
	refuse := func(status, code int, message string, data any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": code, "message": message, "data": data}})
		_, _ = w.Write(msg)
	}
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		Meta      struct {
			Version      string `json:"io.modelcontextprotocol/protocolVersion"`
			Capabilities *struct {
				Elicitation *struct {
					Form *struct{} `json:"form"`
				} `json:"elicitation"`
			} `json:"io.modelcontextprotocol/clientCapabilities"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &p)
	if r.Header.Get("Mcp-Method") != req.Method || r.Header.Get("Mcp-Protocol-Version") != p.Meta.Version ||
		mcpHeader(r, "Mcp-Name") != p.Name {
		refuse(http.StatusBadRequest, mcpHeaderMismatch, "headers and body differ", nil)
		return
	}
	if p.Meta.Version == "" || p.Meta.Capabilities == nil {
		refuse(http.StatusBadRequest, -32602, "_meta is incomplete", nil)
		return
	}
	if p.Meta.Version != MCPStateless {
		refuse(http.StatusBadRequest, mcpUnsupportedVersion, "Unsupported protocol version",
			map[string]any{"supported": []string{MCPStateless}, "requested": p.Meta.Version})
		return
	}
	answer := func(resultType string, res map[string]any, stream bool) {
		res["resultType"] = resultType
		res["_meta"] = map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": "fake-github-mcp", "version": "2.0.0"}}
		writeRPC(w, req.ID, res, stream)
	}
	cached := func(res map[string]any) map[string]any {
		res["ttlMs"], res["cacheScope"] = 0, "private"
		return res
	}
	switch req.Method {
	case "server/discover":
		answer("complete", cached(map[string]any{"supportedVersions": []string{MCPStateless},
			"capabilities": map[string]any{"tools": map[string]any{}}}), false)
	case "tools/list":
		answer("complete", cached(s.page(req.Params)), false)
	case "tools/call":
		t, ok := s.Tool(p.Name)
		if !ok {
			refuse(http.StatusBadRequest, -32602, "unknown tool: "+p.Name, nil)
			return
		}
		props, _ := t.InputSchema["properties"].(map[string]any)
		for name, prop := range props {
			schema, _ := prop.(map[string]any)
			header, _ := schema["x-mcp-header"].(string)
			if v, given := p.Arguments[name]; header != "" && given && mcpHeader(r, "Mcp-Param-"+header) != fmt.Sprint(v) {
				refuse(http.StatusBadRequest, mcpHeaderMismatch, "Mcp-Param-"+header+" differs from the body", nil)
				return
			}
		}
		if t.Ask != "" {
			if e := p.Meta.Capabilities.Elicitation; !t.AskAnyway && (e == nil || e.Form == nil) {
				refuse(http.StatusBadRequest, mcpMissingCapability, "Missing required client capability",
					map[string]any{"requiredCapabilities": map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}})
				return
			}
			answer("input_required", map[string]any{"requestState": "fake-state", "inputRequests": map[string]any{
				"confirm": map[string]any{"method": "elicitation/create", "params": map[string]any{"mode": "form", "message": t.Ask,
					"requestedSchema": map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}}}}}}, false)
			return
		}
		answer("complete", s.run(t, p.Arguments), true)
	default:
		refuse(http.StatusNotFound, -32601, "method not found", nil)
	}
}

// mcpHeader reads a header that may be written as =?base64?…?=.
func mcpHeader(r *http.Request, name string) string {
	v := r.Header.Get(name)
	if in, ok := strings.CutPrefix(v, "=?base64?"); ok {
		if in, ok = strings.CutSuffix(in, "?="); ok {
			b, _ := base64.StdEncoding.DecodeString(in)
			return string(b)
		}
	}
	return v
}
