package fakes

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Gmail fakes the Gmail API subset the v1 connector uses (users/me/profile, messages.list, messages.get,
// messages.send; labels, messages.modify, threads.get and history.list, gmail_mailbox.go;
// drafts, messages.trash and untrash, gmail_drafts.go) and the OIDC userinfo endpoint the send-only identity probe
// uses. Messages come from GmailFixtures and the change script.
type Gmail struct {
	tokens *Tokens

	mu   sync.Mutex
	sent []string // raw RFC 5322 messages accepted by messages.send, its upload form and drafts.send (gmail_sent.go)

	// Script is the change script in front of the API (Env sets it).
	Script *Script

	once  sync.Once
	state *gmailState // scripted messages, label changes and the history (gmail_mailbox.go)
}

func newGmail(t *Tokens) *Gmail {
	t.Add(GoogleToken, Grant{Service: ServiceGoogle, Account: GmailAddress, Scopes: []string{ScopeGmailRead, ScopeGmailSend,
		ScopeGmailModify, ScopeCalendarEvents, ScopeCalendarListRead, ScopeDriveRead, ScopeDrive, ScopeOpenID, ScopeEmail}, Expires: time.Now().Add(24 * time.Hour)})
	return &Gmail{tokens: t}
}

// Sent returns the decoded raw messages accepted by messages.send.
func (g *Gmail) Sent() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.sent)
}

// gmailSendScopes are the scopes users.messages.send takes, any one of them.
var gmailSendScopes = []string{ScopeGmailSend, ScopeGmailCompose, ScopeGmailModify, "https://mail.google.com/"}

var gmailReadScopes = []string{ScopeGmailRead, "https://www.googleapis.com/auth/gmail.modify", "https://mail.google.com/"}

func googleErr(w http.ResponseWriter, status int, reason, msg string) {
	st := map[int]string{401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED", 404: "NOT_FOUND", 400: "INVALID_ARGUMENT"}[status]
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": msg, "status": st,
		"errors": []map[string]string{{"reason": reason, "message": msg}}}})
}

func (g *Gmail) auth(scopes []string, next func(http.ResponseWriter, *http.Request, Grant)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		grant, ok := g.tokens.Lookup(ServiceGoogle, bearer(r))
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://accounts.google.com/", error="invalid_token"`)
			googleErr(w, http.StatusUnauthorized, "authError", "Request had invalid authentication credentials.")
			return
		}
		if !hasAny(grant.Scopes, scopes...) {
			googleErr(w, http.StatusForbidden, "insufficientPermissions", "Request had insufficient authentication scopes.")
			return
		}
		if u := r.PathValue("user"); u != "me" && !strings.EqualFold(u, grant.Account) {
			googleErr(w, http.StatusForbidden, "forbidden", "Delegation denied.")
			return
		}
		next(w, r, grant)
	}
}

func (g *Gmail) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /gmail/v1/users/{user}/profile", g.auth(gmailReadScopes, g.profile))
	mux.HandleFunc("GET /gmail/v1/users/{user}/messages", g.auth(gmailReadScopes, g.list))
	mux.HandleFunc("GET /gmail/v1/users/{user}/messages/{id}", g.auth(gmailReadScopes, g.get))
	mux.HandleFunc("POST /gmail/v1/users/{user}/messages/send", g.auth(gmailSendScopes, g.send))
	g.registerMailbox(mux)
	g.registerFiles(mux)
	g.registerDrafts(mux)  // google 1.6.0
	g.registerUploads(mux) // google 1.8.0
	if g.Script != nil && g.Script.Apply == nil {
		g.Script.Apply = g.apply
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		googleErr(w, http.StatusNotFound, "notFound", "Not Found")
	})
	return g.Script.Handler(mux)
}

// scriptAuth accepts a request for the change script with any Google token the fake issued.
func (g *Gmail) scriptAuth(r *http.Request) bool {
	_, ok := g.tokens.Lookup(ServiceGoogle, bearer(r))
	return ok
}

// GoogleSub is Google's stable id of the account with this address.
func GoogleSub(address string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(address)))
	return fmt.Sprintf("1100000000%011d", h.Sum32())
}

func (g *Gmail) userinfoHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/userinfo", func(w http.ResponseWriter, r *http.Request) {
		grant, ok := g.tokens.Lookup(ServiceGoogle, bearer(r))
		if !ok {
			googleErr(w, http.StatusUnauthorized, "authError", "Invalid Credentials")
			return
		}
		out := map[string]any{"sub": GoogleSub(grant.Account)}
		if hasAll(grant.Scopes, ScopeEmail) {
			out["email"], out["email_verified"] = grant.Account, true
		}
		writeJSON(w, http.StatusOK, out)
	})
	return mux
}

func (g *Gmail) profile(w http.ResponseWriter, _ *http.Request, grant Grant) {
	writeJSON(w, http.StatusOK, map[string]any{"emailAddress": grant.Account, "messagesTotal": len(GmailFixtures),
		"threadsTotal": len(GmailFixtures), "historyId": g.historyID()})
}

// list supports maxResults, pageToken, labelIds, includeSpamTrash and a q in Gmail's search syntax
// (gmail_query.go); newest first like Gmail.
func (g *Gmail) list(w http.ResponseWriter, r *http.Request, _ Grant) {
	q := r.URL.Query()
	query := parseGmailQuery(q.Get("q"), g.now())
	spamTrash := q.Get("includeSpamTrash") == "true" || query.spamTrash ||
		slices.ContainsFunc(q["labelIds"], func(l string) bool { return l == "SPAM" || l == "TRASH" })
	var matched []map[string]string
	all := g.messages()
	for i := len(all) - 1; i >= 0; i-- {
		m := all[i]
		if !spamTrash && slices.ContainsFunc(m.Labels, func(l string) bool { return l == "SPAM" || l == "TRASH" }) {
			continue
		}
		if hasAll(m.Labels, q["labelIds"]...) && query.match(m) {
			matched = append(matched, map[string]string{"id": m.ID, "threadId": m.ThreadID()})
		}
	}
	limit, _ := strconv.Atoi(q.Get("maxResults"))
	if limit <= 0 {
		limit = 100
	}
	off, _ := strconv.Atoi(q.Get("pageToken"))
	off = min(max(off, 0), len(matched))
	end := min(off+limit, len(matched))
	out := map[string]any{"resultSizeEstimate": len(matched)}
	if end > off {
		out["messages"] = matched[off:end]
	}
	if end < len(matched) {
		out["nextPageToken"] = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, out)
}

// now is the fake's clock (the change script's), which newer_than: and older_than: count back from.
func (g *Gmail) now() time.Time {
	if g.Script != nil {
		return g.Script.Clock().Now()
	}
	return time.Now()
}

func (g *Gmail) get(w http.ResponseWriter, r *http.Request, _ Grant) {
	m, ok := g.message(r.PathValue("id"))
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "full"
	}
	if !ok {
		if d := g.draftMessage(r.PathValue("id")); d != nil {
			writeJSON(w, http.StatusOK, d.wire(format)["message"]) // a draft's message is a message too
			return
		}
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, m.Wire(format, r.URL.Query()["metadataHeaders"]...))
}

func (g *Gmail) send(w http.ResponseWriter, r *http.Request, _ Grant) {
	var in struct {
		Raw      string `json:"raw"`
		ThreadID string `json:"threadId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Raw == "" {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "'raw' RFC822 payload message string or uploading message via /upload/* URL required")
		return
	}
	raw, err := base64.URLEncoding.DecodeString(padB64(in.Raw))
	if err != nil {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid value for ByteString")
		return
	}
	id, thread := g.deliver(string(raw), in.ThreadID)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "threadId": thread, "labelIds": []string{"SENT"}})
}

func padB64(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}
