package fakes

import "encoding/json"

// GoogleTools are the tools of Google's MCP servers, by the servers' ids in the connector's manifest.
type GoogleTools struct{ Env *Env }

// ListTools returns the definitions of server's tools.
func (g GoogleTools) ListTools(server string) []json.RawMessage {
	switch server {
	case "drive":
		return g.Env.Drive.ListTools(server)
	case "gmail":
		return g.Env.Gmail.ListTools(server)
	case "calendar":
		return g.Env.Calendar.ListTools(server)
	}
	return nil
}

// CallTool answers a call of one of server's tools: {"result": …} as an MCP server does.
func (g GoogleTools) CallTool(server, tool string, args json.RawMessage) json.RawMessage {
	switch server {
	case "drive":
		return g.Env.Drive.CallTool(server, tool, args)
	case "gmail":
		return g.Env.Gmail.CallTool(server, tool, args)
	case "calendar":
		return g.Env.Calendar.CallTool(server, tool, args)
	}
	return toolError("Unknown server " + server)
}

func toolDefs(b []byte) []json.RawMessage {
	var defs []json.RawMessage
	if err := json.Unmarshal(b, &defs); err != nil {
		return nil // no tools: every call by one then fails
	}
	return defs
}

func toolResult(v any) json.RawMessage {
	b, err := json.Marshal(map[string]any{"result": map[string]any{"structuredContent": v}})
	if err != nil {
		return toolError(err.Error())
	}
	return b
}

func toolError(text string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"result": map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": text}}}})
	return b
}
