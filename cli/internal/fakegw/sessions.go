package fakegw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Work sessions as the gateway runs them for child profiles (24 Work sessions; the contract is in
// gateway/internal/tokens/profilesession_test.go): POST /v1/sessions records the family that created the session,
// and a token exchange that joins it (kelso_session=<wsid>) is admitted only from that family. A session of the
// subject's lineage that ended (closed or past its expiry) is the OAuth error session_ended with status 409; an
// unknown session, or one another family created (a parent that signed in again), is invalid_request
// "kelso_session: outside the lineage".

// CreateSession creates a work session for the caller (05 Work sessions); the fake records its id, TTL and the
// creating family.
func (g *Gateway) CreateSession(ctx context.Context, req gen.CreateSessionRequestObject) (gen.CreateSessionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ttl := 24 * time.Hour
	if req.Body != nil && req.Body.Ttl != nil {
		d, err := time.ParseDuration(*req.Body.Ttl)
		if err != nil || d <= 0 || d > 168*time.Hour {
			return nil, fmt.Errorf("fakegw: session ttl %q", *req.Body.Ttl)
		}
		ttl = d
	}
	g.n++
	ws := gen.WorkSession{Id: sessionID(g.n), Taint: gen.TaintNone, ConfMax: gen.Public, ExpiresAt: g.now().Add(ttl)}
	g.Sessions = append(g.Sessions, ws)
	if g.sessionFamily == nil {
		g.sessionFamily = map[string]string{}
	}
	fam, _ := ctx.Value(familyKey{}).(string)
	g.sessionFamily[ws.Id] = fam
	return gen.CreateSession201JSONResponse(ws), nil
}

// CloseSession closes a work session the fake created.
func (g *Gateway) CloseSession(_ context.Context, req gen.CloseSessionRequestObject) (gen.CloseSessionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.Sessions {
		if g.Sessions[i].Id == req.Session {
			now := g.now()
			g.Sessions[i].ClosedAt = &now
			return gen.CloseSession204Response{}, nil
		}
	}
	return nil, fmt.Errorf("fakegw: no session %q", req.Session)
}

// EndSession ends a work session as the gateway's idle or maximum limit would.
func (g *Gateway) EndSession(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.Sessions {
		if g.Sessions[i].Id == id {
			g.Sessions[i].ExpiresAt = g.now().Add(-time.Second)
			return
		}
	}
	g.T.Errorf("fakegw: no session %q", id)
}

// EndEverySession ends the work sessions of every login, whose access tokens stop working with them.
func (g *Gateway) EndEverySession() {
	g.mu.Lock()
	defer g.mu.Unlock()
	over := sessionID(1 << 20)
	g.Sessions = append(g.Sessions, gen.WorkSession{Id: over, ExpiresAt: g.now().Add(-time.Second)})
	if g.familySession == nil {
		g.familySession = map[string]string{}
	}
	for _, r := range g.refresh {
		g.familySession[r.family] = over
	}
	for k, v := range g.access {
		v.expiry = g.now().Add(-time.Minute)
		g.access[k] = v
	}
}

// sessionID is a valid ws_ id (26 characters of base32, lower case) for the fake's counter.
func sessionID(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	b := []byte(strings.Repeat("a", 26))
	for i := len(b) - 1; n > 0 && i >= 0; i-- {
		b[i] = alphabet[n%32]
		n /= 32
	}
	return "ws_" + string(b)
}

// joinSession checks kelso_session=<wsid> of a token exchange whose subject is family; nil admits it. g.mu is held.
func (g *Gateway) joinSession(family, session string) gen.OauthTokenResponseObject {
	if session == "" || session == "new" || session == "child" {
		return nil
	}
	creator, known := g.sessionFamily[session]
	if !known || creator != family {
		return oauthRefusal{status: http.StatusBadRequest, code: "invalid_request", desc: "kelso_session: outside the lineage"}
	}
	if g.sessionOver(session) {
		return oauthRefusal{status: http.StatusConflict, code: "session_ended", desc: "kelso_session"}
	}
	return nil
}

// sessionOver reports whether a session the fake created was closed or has expired. g.mu is held.
func (g *Gateway) sessionOver(session string) bool {
	for _, ws := range g.Sessions {
		if ws.Id == session {
			return ws.ClosedAt != nil || !g.now().Before(ws.ExpiresAt)
		}
	}
	return false
}

// oauthRefusal is an OAuth error with a status and description the generated responses don't cover (409).
type oauthRefusal struct {
	status     int
	code, desc string
	cause      string // the member code, beside the standard error
}

func (o oauthRefusal) VisitOauthTokenResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(o.status)
	body := map[string]any{"error": o.code, "error_description": o.desc}
	if o.cause != "" {
		body["code"], body["can_pass"] = o.cause, false
	}
	return json.NewEncoder(w).Encode(body)
}
