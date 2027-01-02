// Package fakes runs in-process HTTPS fakes of the services the v1 connectors call (GitHub REST, Slack Web API,
// Gmail with OIDC userinfo) and a generic OAuth 2 authorization server, for every module's tests.
// Nothing here talks to a real service: one TLS listener on loopback serves every fake host, with a
// certificate from a per-Env test CA.
//
// Usage:
//
//	env := fakes.Start(t)
//	client := env.Client()                       // trusts env.CA, dials every fake host on loopback
//	resp, _ := client.Get(env.URL(fakes.HostGitHubAPI) + "/user") // with Authorization: Bearer fakes.GitHubToken
//
// A broker under test uses env.Resolve (host → "127.0.0.1:port") in its dialer and env.CA.Pool as its roots. Note
// that the broker's SSRF check refuses loopback unless the fence names the host; tests inject env.DialContext as
// the dialer after the check, or configure the check to allow the resolver's address.
//
// Secrets are canaries (conformance/testkit/canary). Fixture data is in fixtures.go and gmail_fixtures.go; the test
// manifests for the fakes are in manifests/ (Manifest, Manifests).
package fakes

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/clock"
)

// Fake host names. They are the real service hosts (so manifests and fences look like production) plus one reserved
// .test host for the generic authorization server.
const (
	HostGitHubAPI = "api.github.com"
	HostSlack     = "slack.com"
	HostGmail     = "gmail.googleapis.com"
	HostUserinfo  = "openidconnect.googleapis.com"
	HostOAuth     = "auth.fakes.test"
)

// ScriptEpoch is the time of the change scripts' clock when the fakes start: the time of the fixtures.
var ScriptEpoch = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// Hosts lists every host the fakes serve.
var Hosts = []string{HostGitHubAPI, HostSlack, HostGmail, HostUserinfo, HostOAuth}

// Env is one running set of fakes. Its state (issues, messages, tokens) is private to the test that started it.
type Env struct {
	CA      *CA
	Addr    string            // "127.0.0.1:port" of the TLS listener
	Resolve map[string]string // every fake host → Addr

	Tokens *Tokens      // access tokens every fake accepts
	OAuth  *OAuthServer // the authorization server
	GitHub *GitHub
	Slack  *Slack
	Gmail  *Gmail
	Jira   *Jira // HostAtlassianCloud and HostJiraServer
	// Confluence is Confluence Cloud on the same site, under /wiki/ (confluence.go).
	Confluence *Confluence
	Linear     *Linear // linear.go
	GitLab     *GitLab
	Notion     *Notion
	// GitHubMCP is GitHub's remote MCP server (tier 2r, mcp.go).
	GitHubMCP *MCPServer
	// NotionMCP is Notion's remote MCP server with its own authorization server (notion_mcp.go).
	NotionMCP *NotionMCP
	// SlackMCP is Slack's remote MCP server and its sign-in on slack.com (slack_mcp.go).
	SlackMCP *SlackMCP

	Mattermost *Mattermost
	Telegram   *Telegram
	// Clock is the fake clock of every change script, at ScriptEpoch when the fakes start.
	Clock *clock.Fake

	Calendar *Calendar // Google Calendar on HostCalendar
	Drive    *Drive    // Google Drive on the same host
	// Microsoft is Microsoft Graph's mail on HostMicrosoftGraph, with the sign-in on HostMicrosoftLogin (microsoft.go).
	Microsoft *Microsoft
	Files     *FileHost // HostFiles and HostFilesStorage (filehost.go)

	srv *http.Server

	mu       sync.Mutex
	requests []Recorded
	faults   map[string][]Fault // host → queued faults
}

// Recorded is one request a fake received. Header values of Authorization are kept verbatim so tests can check
// which credential the broker injected; tests must not print them outside canary checks.
type Recorded struct {
	Host   string
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
	At     time.Time // when the fake received it (the real clock, not Clock)
}

// Fault makes the next request to a host fail instead of being served.
type Fault struct {
	Header *http.Header // A pointer keeps an absent fault comparable to Fault{}.
	// Started and Release stop at a known request boundary without a timed sleep.
	Started chan<- struct{} `json:"-"`
	Release <-chan struct{} `json:"-"`
	Status  int             // HTTP status to answer with; 0 with Drop closes the connection
	Body    string          // response body
	Delay   time.Duration   // wait before answering (bounded by the request context)
	Drop    bool            // hijack and close the connection without a response
	// LoseAnswer lets the service handle the request and then closes the connection, so the caller can't tell whether
	// it was handled (a token endpoint that spent the refresh token and whose new pair never arrived).
	LoseAnswer bool
	Path       string // only for a request whose path ends so; the others are served meanwhile
}

// Start starts the fakes and stops them when the test ends.
func Start(t testing.TB) *Env {
	t.Helper()
	env, err := start()
	if err != nil {
		t.Fatalf("fakes: %v", err)
	}
	t.Cleanup(env.close)
	return env
}

func start() (*Env, error) {
	ca, err := newCA()
	if err != nil {
		return nil, err
	}
	cert, err := ca.Issue(Hosts...)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	env := &Env{CA: ca, Addr: ln.Addr().String(), Resolve: map[string]string{}, faults: map[string][]Fault{}}
	for _, h := range Hosts {
		env.Resolve[h] = env.Addr
	}
	env.Tokens = newTokens()
	env.OAuth = newOAuthServer(env.Tokens)
	env.GitHub = newGitHub(env.Tokens)
	env.GitHub.oauth = env.OAuth
	env.Slack = newSlack(env.Tokens)
	env.Gmail = newGmail(env.Tokens)
	env.Calendar = newCalendar(env.Tokens)
	env.Drive = newDrive(env.Tokens)
	env.Clock = clock.NewFake(ScriptEpoch)
	env.GitHub.Script = NewScript(env.Clock, env.GitHub.scriptAuth)
	env.Slack.Script = NewScript(env.Clock, env.Slack.scriptAuth)
	env.Slack.clock = env.Clock
	env.Gmail.Script = NewScript(env.Clock, env.Gmail.scriptAuth)
	env.Jira = newJira(env.Tokens, env.Clock)
	env.Confluence = newConfluence(env.Tokens, env.Clock)
	env.Jira.confluenceMedia = env.Confluence.media
	env.Calendar.Script = NewScript(env.Clock, env.Calendar.scriptAuth)
	env.Linear = newLinear(env.Tokens, env.OAuth, env.Clock)
	env.Linear.Script = NewScript(env.Clock, env.Linear.scriptAuth)
	env.GitLab = newGitLab(env.Tokens, env.OAuth, env.Clock)
	env.Notion = newNotion(env.Tokens, env.OAuth, env.Clock)
	env.GitHubMCP = newGitHubMCP(env.Tokens) // tier 2r
	env.NotionMCP = newNotionMCP(env.Tokens)
	env.SlackMCP = newSlackMCP(env.Tokens) // Slack drafts
	env.Mattermost = newMattermost(env.Tokens, env.Clock)
	env.Telegram = newTelegram(env.Tokens, env.Clock)
	env.Microsoft = newMicrosoft(env.Tokens, env.OAuth)
	env.Files = newFileHost(env.Clock, env.Addr)
	env.GitLab.SetObjectStore(env.Files) // gitlab_files.go

	hosts := map[string]http.Handler{
		HostGitHubAPI: env.GitHub.handler(),
		HostSlack:     env.SlackMCP.slackHandler(env.Slack.handler()),
		HostGmail:     env.Gmail.handler(),
		HostUserinfo:  env.Gmail.userinfoHandler(),
		HostOAuth:     env.OAuth.handler(),

		HostAtlassianCloud: atlassianSite(env.Jira.handler(), env.Confluence.handler()), HostJiraServer: env.Jira.handler(),
		HostCalendar:        googleAPIs(env.Calendar.handler(), env.Drive.handler()),
		HostLinear:          linearOAuthRoutes(env.Linear.handler(), env.OAuth),
		HostLinearAuthorize: linearOAuthRoutes(http.NotFoundHandler(), env.OAuth),
		HostGitLab:          env.GitLab.handler(),
		HostNotion:          env.Notion.handler(),
		HostNotionFiles:     env.Notion.filesHandler(),

		HostMattermost: env.Mattermost.handler(),
		HostTelegram:   env.Telegram.handler(),

		HostMicrosoftGraph: env.Microsoft.handler(),
		HostMicrosoftLogin: microsoftLogin(env.OAuth),
	}
	hosts[HostSlackSocket] = env.Slack.socketHandler()
	hosts[HostSlackMCP] = env.SlackMCP.handler()   // Slack drafts (slack_mcp.go)
	hosts[HostNotionMCP] = env.NotionMCP.handler() // notion_mcp.go
	hosts[HostGitHubMCP] = env.GitHubMCP.handler() // tier 2r (mcp.go)
	hosts[HostLinearUploads] = env.Linear.uploadsHandler()
	hosts[HostLinearStorage] = env.Linear.storageHandler() // linear_upload.go
	hosts[HostSlackFiles] = env.Slack.filesHandler()
	hosts[HostFiles], hosts[HostFilesStorage] = env.Files.handler(HostFiles), env.Files.handler(HostFilesStorage)
	hosts[HostAtlassianMedia] = env.Jira.mediaHandler()                                       // jira_files.go
	hosts[HostGitHubReleaseAssets] = env.GitHub.assetHost(HostGitHubReleaseAssets, env.Clock) // github_files.go
	hosts[HostGitHubObjects] = env.GitHub.assetHost(HostGitHubObjects, env.Clock)             // github_files.go
	hosts[HostGitHubUploads] = env.GitHub.uploadsHandler()                                    // github_upload.go
	env.srv = &http.Server{
		Handler:           env.route(hosts),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // handshake failures are expected in negative tests
	}
	go func() { _ = env.srv.ServeTLS(ln, "", "") }()
	return env, nil
}

func (e *Env) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.srv.Shutdown(ctx)
}

// URL returns the base URL of a fake host ("https://api.github.com"). Reachable only through Client, DialContext or
// Resolve.
func (e *Env) URL(host string) string { return "https://" + host }

// DialContext dials fake hosts on loopback and refuses every other address, so a test can't reach the network by
// accident.
func (e *Env) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	target, ok := e.Resolve[strings.ToLower(host)]
	if !ok {
		return nil, errors.New("fakes: no fake for " + addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

// Transport returns an HTTP transport that trusts the test CA and dials through DialContext.
func (e *Env) Transport() *http.Transport {
	return &http.Transport{
		DialContext:       e.DialContext,
		TLSClientConfig:   &tls.Config{RootCAs: e.CA.Pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
}

// Client returns an HTTP client for the fakes that does not follow redirects (OAuth tests read Location).
func (e *Env) Client() *http.Client {
	return &http.Client{
		Transport:     e.Transport(),
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Inject queues faults for the next requests to host, in order.
func (e *Env) Inject(host string, faults ...Fault) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.faults[host] = append(e.faults[host], faults...)
}

// ClearFaults drops the faults still queued for host.
func (e *Env) ClearFaults(host string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.faults, host)
}

// Requests returns the requests received so far, optionally only those for one host.
func (e *Env) Requests(host string) []Recorded {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Recorded
	for _, r := range e.requests {
		if host == "" || r.Host == host {
			out = append(out, r)
		}
	}
	return out
}

const maxBody = 1 << 20

func (e *Env) route(hosts map[string]http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := time.Now()
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		body, err := readBody(r)
		if err != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		e.mu.Lock()
		e.requests = append(e.requests, Recorded{Host: host, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: body, At: at})
		var fault *Fault
		if i := slices.IndexFunc(e.faults[host], func(f Fault) bool { return strings.HasSuffix(r.URL.Path, f.Path) }); i >= 0 {
			f := e.faults[host][i]
			fault, e.faults[host] = &f, slices.Delete(e.faults[host], i, i+1)
		}
		e.mu.Unlock()

		if fault != nil && fault.LoseAnswer {
			if h, ok := hosts[host]; ok {
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
			serveFault(w, r, Fault{Delay: fault.Delay, Drop: true, Started: fault.Started, Release: fault.Release})
			return
		}
		if fault != nil {
			serveFault(w, r, *fault)
			return
		}
		h, ok := hosts[host]
		if !ok {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func serveFault(w http.ResponseWriter, r *http.Request, f Fault) {
	if f.Started != nil {
		select {
		case f.Started <- struct{}{}:
		case <-r.Context().Done():
			return
		}
	}
	if f.Release != nil {
		select {
		case <-f.Release:
		case <-r.Context().Done():
			return
		}
	}
	if f.Delay > 0 {
		select {
		case <-time.After(f.Delay):
		case <-r.Context().Done():
			return
		}
	}
	if f.Drop {
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
		// HTTP/2 can't hijack: abort the stream.
		panic(http.ErrAbortHandler) //nolint:forbidigo // net/http aborts the stream on this sentinel; fakes only
	}
	status := f.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	if f.Header != nil {
		for name, values := range *f.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(f.Body))
}
