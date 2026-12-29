package fakes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Notion's remote MCP server and its own authorization server, as Notion runs them on one host: the MCP
// endpoint takes only tokens its authorization server issued (service ServiceNotionMCP: the Notion API fake refuses
// them), and the host publishes its protected resource metadata (RFC 9728), its authorization server metadata (RFC
// 8414), dynamic client registration (RFC 7591) and the authorization code flow with PKCE. Registered clients are
// public; the resource parameter must name the MCP server when it is sent.
const (
	HostNotionMCP    = "mcp.notion.com"
	NotionMCPPath    = "/mcp"
	ServiceNotionMCP = "notion-mcp"
	// NotionMCPScope is the one scope the server lists.
	NotionMCPScope = "default"
	// NotionMCPToolSearch is a read tool of the fake.
	NotionMCPToolSearch = "notion-search"
	// NotionMCPAccount is the account its consent signs in.
	NotionMCPAccount = "notion-mcp-user"
)

func init() { Hosts = append(Hosts, HostNotionMCP) }

// NotionMCP is the fake host.
type NotionMCP struct {
	Server *MCPServer
	OAuth  *OAuthServer

	mu sync.Mutex
	// NoRegistration makes the authorization server's metadata name no registration endpoint.
	NoRegistration bool
	// WrongIssuer makes its metadata name another issuer.
	WrongIssuer bool
	// NoScopes makes the protected resource metadata list no scopes_supported.
	NoScopes bool
	// SendsISS makes its metadata say it puts iss in every authorization response (RFC 9207).
	SendsISS bool
	// ListsMore are scopes the resource metadata lists besides NotionMCPScope that a consent never grants, as
	// Atlassian's server lists every product's scopes and grants those the site has.
	ListsMore  []string
	registered int
	resources  []string // the resource parameter of each authorization and token request
}

func newNotionMCP(tokens *Tokens) *NotionMCP {
	srv := &MCPServer{tokens: tokens, service: ServiceNotionMCP, path: NotionMCPPath + "/", sessions: map[string]bool{}}
	srv.tools = []MCPTool{{Name: NotionMCPToolSearch, Description: "Search the workspace.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}},
		Answer: func(args map[string]any) (string, map[string]any, bool) {
			return "Found: Roadmap", map[string]any{"results": []any{"Roadmap"}}, false
		}}}
	oa := newOAuthServer(tokens)
	oa.clients = map[string]Client{}
	return &NotionMCP{Server: srv, OAuth: oa}
}

// Registered is how many clients registered.
func (n *NotionMCP) Registered() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.registered
}

// Resources returns the resource parameters received.
func (n *NotionMCP) Resources() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.resources...)
}

func (n *NotionMCP) handler() http.Handler {
	base := "https://" + HostNotionMCP
	resource := base + NotionMCPPath
	oauth := n.OAuth.handler()
	mux := http.NewServeMux()
	prm := func(w http.ResponseWriter, _ *http.Request) {
		n.mu.Lock()
		doc := map[string]any{"resource": resource, "authorization_servers": []string{base},
			"scopes_supported": append([]string{NotionMCPScope}, n.ListsMore...), "bearer_methods_supported": []string{"header"}}
		if n.NoScopes {
			delete(doc, "scopes_supported")
		}
		n.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource"+NotionMCPPath, prm)
	// The root document names the origin as the resource, as Notion's does.
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"resource": base, "authorization_servers": []string{base},
			"scopes_supported": []string{NotionMCPScope}})
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		n.mu.Lock()
		noReg, wrong, iss := n.NoRegistration, n.WrongIssuer, n.SendsISS
		n.mu.Unlock()
		md := map[string]any{"issuer": base, "authorization_endpoint": base + OAuthAuthorizePath,
			"token_endpoint": base + OAuthTokenPath, "response_types_supported": []string{"code"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"}}
		if !noReg {
			md["registration_endpoint"] = base + "/register"
		}
		if wrong {
			md["issuer"] = "https://elsewhere.example"
		}
		if iss {
			md["authorization_response_iss_parameter_supported"] = true
		}
		writeJSON(w, http.StatusOK, md)
	})
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RedirectURIs []string `json:"redirect_uris"`
			Auth         string   `json:"token_endpoint_auth_method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.RedirectURIs) == 0 || req.Auth != "none" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata"})
			return
		}
		n.mu.Lock()
		n.registered++
		id := "notion-mcp-client-" + randomHex(8)
		more := slices.Clone(n.ListsMore)
		n.mu.Unlock()
		n.OAuth.Register(Client{ID: id, Service: ServiceNotionMCP, Scopes: append([]string{NotionMCPScope}, more...),
			RedirectURIs: req.RedirectURIs, RequirePKCE: true, Account: NotionMCPAccount})
		if len(more) > 0 {
			n.OAuth.GrantOnly(id, NotionMCPScope)
		}
		writeJSON(w, http.StatusCreated, map[string]any{"client_id": id, "redirect_uris": req.RedirectURIs,
			"token_endpoint_auth_method": "none"})
	})
	checkResource := func(w http.ResponseWriter, got string) bool {
		n.mu.Lock()
		n.resources = append(n.resources, got)
		n.mu.Unlock()
		if got != "" && got != resource {
			oauthError(w, http.StatusBadRequest, "invalid_target", "resource")
			return false
		}
		return true
	}
	mux.HandleFunc("GET "+OAuthAuthorizePath, func(w http.ResponseWriter, r *http.Request) {
		if checkResource(w, r.URL.Query().Get("resource")) {
			oauth.ServeHTTP(w, r)
		}
	})
	mux.HandleFunc("POST "+OAuthTokenPath, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_request", "bad form")
			return
		}
		if checkResource(w, r.PostForm.Get("resource")) {
			oauth.ServeHTTP(w, r)
		}
	})
	mcp := n.Server.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == NotionMCPPath || strings.HasPrefix(r.URL.Path, NotionMCPPath+"/") {
			mcp.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
