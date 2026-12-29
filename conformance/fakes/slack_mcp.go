package fakes

import (
	"net/http"
	"sync"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Slack's remote MCP server (31 Custom MCP servers), as Slack publishes it: the MCP endpoint on mcp.slack.com
// takes only user tokens of its own sign-in (service ServiceSlackMCP: the Slack Web API fake refuses them), and its
// authorization server metadata (issuer mcp.slack.com) names the authorize endpoint on slack.com
// (/oauth/v2_user/authorize) and the token endpoint oauth.v2.user.access, with PKCE S256, client_secret_post and no
// registration endpoint: the client is the Slack app's own (SlackMCPClient), confidential. The token answer has
// Slack's ok:true, user_id and team beside the access token at the top level.
const (
	HostSlackMCP    = "mcp.slack.com"
	SlackMCPPath    = "/mcp"
	ServiceSlackMCP = "slack-mcp"
	// SlackMCPAuthorizePath and SlackMCPTokenPath are the sign-in's endpoints on slack.com.
	SlackMCPAuthorizePath = "/oauth/v2_user/authorize"
	SlackMCPTokenPath     = "/api/oauth.v2.user.access"
	// Tools of the fake: the draft tool, a send and a search.
	SlackMCPToolDraft  = "slack_send_message_draft"
	SlackMCPToolSend   = "slack_send_message"
	SlackMCPToolSearch = "slack_search_public"
)

// SlackMCPScopes are the scopes the server lists (a part of Slack's 34).
var SlackMCPScopes = []string{"channels:history", "channels:read", "chat:write", "groups:history", "groups:read",
	"im:history", "im:read", "mpim:history", "mpim:read", "search:read.public", "search:read.private",
	"search:read.mpim", "search:read.im", "search:read.files", "search:read.users", "users:read", "users:read.email",
	"files:read", "reactions:read", "canvases:read", "canvases:write"}

// SlackMCPClient is the Slack app whose MCP server setting is on: a confidential client, registered by its owner.
var SlackMCPClient = Client{ID: "kelso-test-slack-mcp", Secret: canary.ClientSecret("slack-mcp"),
	Service: ServiceSlackMCP, Scopes: SlackMCPScopes, Account: SlackUserID}

func init() { Hosts = append(Hosts, HostSlackMCP) }

// SlackMCP is the fake host and its sign-in.
type SlackMCP struct {
	Server *MCPServer
	OAuth  *OAuthServer

	mu sync.Mutex
	// Drafts are the drafts the draft tool saved, by channel (the person's Drafts & Sent): one per conversation.
	Drafts map[string]string
	// team is the workspace the sign-in's token answer names (team.id); empty: SlackTeamID (SetTeam).
	team string
}

// SetTeam makes the sign-in's token answers name another workspace; "" names SlackTeamID again.
func (s *SlackMCP) SetTeam(team string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.team = team
}

func newSlackMCP(tokens *Tokens) *SlackMCP {
	s := &SlackMCP{Drafts: map[string]string{}}
	srv := &MCPServer{tokens: tokens, service: ServiceSlackMCP, path: SlackMCPPath + "/", sessions: map[string]bool{}}
	msg := map[string]any{"type": "object", "properties": map[string]any{
		"channel_id": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}},
		"required": []string{"channel_id", "message"}}
	srv.tools = []MCPTool{
		{Name: SlackMCPToolDraft, Description: "Create a draft message in a Slack channel. The draft is saved to the user's Drafts & Sent without sending.",
			InputSchema: msg, Answer: func(args map[string]any) (string, map[string]any, bool) {
				ch, _ := args["channel_id"].(string)
				text, _ := args["message"].(string)
				s.mu.Lock()
				defer s.mu.Unlock()
				if _, ok := s.Drafts[ch]; ok {
					return "draft_already_exists", nil, true
				}
				s.Drafts[ch] = text
				return "Draft saved in " + ch, map[string]any{"channel_id": ch}, false
			}},
		{Name: SlackMCPToolSend, Description: "Send a message to a Slack channel.", InputSchema: msg,
			Answer: func(args map[string]any) (string, map[string]any, bool) {
				return "Sent", map[string]any{"channel_id": args["channel_id"], "ts": "1768469400.000100"}, false
			}},
		{Name: SlackMCPToolSearch, Description: "Search public channels.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}},
			Annotations: map[string]any{"readOnlyHint": true},
			Answer: func(map[string]any) (string, map[string]any, bool) {
				return "1 match in #general", nil, false
			}},
	}
	s.Server = srv
	s.OAuth = newOAuthServer(tokens)
	s.OAuth.clients = map[string]Client{SlackMCPClient.ID: SlackMCPClient}
	// oauth.v2.user.access answers ok, the person's user_id and the workspace (team.id) beside the token
	// (docs.slack.dev, oauth.v2.user.access, read 2026-12).
	s.OAuth.answer = func(account string, body map[string]any) {
		s.mu.Lock()
		team := s.team
		s.mu.Unlock()
		if team == "" {
			team = SlackTeamID
		}
		body["ok"], body["user_id"] = true, account
		body["team"] = map[string]any{"id": team, "name": "Kelso Test"}
	}
	return s
}

// Draft returns the draft saved for a channel.
func (s *SlackMCP) Draft(channel string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.Drafts[channel]
	return t, ok
}

// handler serves mcp.slack.com: the metadata and the MCP endpoint.
func (s *SlackMCP) handler() http.Handler {
	base := "https://" + HostSlackMCP
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"resource": base, "authorization_servers": []string{base},
			"scopes_supported": SlackMCPScopes, "bearer_methods_supported": []string{"header", "form"},
			"resource_name": "Slack API"})
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"issuer": base,
			"authorization_endpoint":   "https://" + HostSlack + SlackMCPAuthorizePath,
			"token_endpoint":           "https://" + HostSlack + SlackMCPTokenPath,
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
			"code_challenge_methods_supported":      []string{"S256"}, "scopes_supported": SlackMCPScopes})
	})
	mcp := s.Server.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == SlackMCPPath || r.URL.Path == SlackMCPPath+"/" {
			mcp.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// slackHandler serves the sign-in's endpoints on slack.com and passes everything else to the Web API fake.
func (s *SlackMCP) slackHandler(api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == SlackMCPAuthorizePath:
			s.OAuth.authorize(w, r)
		case r.Method == http.MethodPost && r.URL.Path == SlackMCPTokenPath:
			s.OAuth.token(w, r)
		default:
			api.ServeHTTP(w, r)
		}
	})
}
