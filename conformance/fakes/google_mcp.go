package fakes

import "encoding/json"

// Google's MCP servers over HTTP, by their ids in the connector's manifest. They take the same tokens as the API fakes: that the
// OAuth app has to be marked for AI agents is Google's own check, which no fake makes.
var googleMCPHosts = map[string]string{
	"drive": "drivemcp.googleapis.com", "gmail": "gmailmcp.googleapis.com", "calendar": "calendarmcp.googleapis.com",
}

func init() {
	for _, host := range googleMCPHosts {
		Hosts = append(Hosts, host)
	}
}

// newGoogleMCP serves env's GoogleTools.
func newGoogleMCP(env *Env) map[string]*MCPServer {
	tools, out := GoogleTools{env}, map[string]*MCPServer{}
	for id := range googleMCPHosts {
		s := &MCPServer{tokens: env.Tokens, service: ServiceGoogle, path: "/mcp/v1/", sessions: map[string]bool{}}
		for _, def := range tools.ListTools(id) {
			var t MCPTool
			if json.Unmarshal(def, &t) != nil {
				continue // the tool is then unknown to whoever calls it
			}
			t.Answer = func(args map[string]any) (string, map[string]any, bool) {
				in, _ := json.Marshal(args)
				var a struct {
					Result struct {
						Content []struct {
							Text string `json:"text"`
						} `json:"content"`
						Structured map[string]any `json:"structuredContent"`
						IsError    bool           `json:"isError"`
					} `json:"result"`
				}
				if err := json.Unmarshal(tools.CallTool(id, t.Name, in), &a); err != nil {
					return err.Error(), nil, true
				}
				text := ""
				if len(a.Result.Content) > 0 {
					text = a.Result.Content[0].Text
				}
				return text, a.Result.Structured, a.Result.IsError
			}
			s.tools = append(s.tools, t)
		}
		out[id] = s
	}
	return out
}
