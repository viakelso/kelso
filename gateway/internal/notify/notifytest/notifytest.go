// Package notifytest has in-process HTTPS fakes of the endpoints approval notifications reach (ADR-0054): the
// Telegram Bot API, an ntfy server and a webhook receiver. Each records the requests it got and can be told to
// fail with a status.
package notifytest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Request is one request a fake received.
type Request struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

// JSON decodes the request body into a map.
func (r Request) JSON() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.Body, &m)
	return m
}

// Server is a fake endpoint.
type Server struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []Request
	status int
	next   int
}

// Requests returns the requests received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Fail makes every later request answer status (0: succeed again).
func (s *Server) Fail(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func start(t testing.TB, reply func(s *Server, r Request) (int, string)) *Server {
	t.Helper()
	s := &Server{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		req := Request{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: b}
		s.mu.Lock()
		s.reqs = append(s.reqs, req)
		status := s.status
		s.next++
		s.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"ok":false,"description":"failed on purpose"}`)
			return
		}
		code, body := reply(s, req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

// Telegram fakes the Bot API: sendMessage answers a new message id, editMessageText answers ok, and any path not
// of the form /bot<token>/<method> is 404.
func Telegram(t testing.TB) *Server {
	return start(t, func(s *Server, r Request) (int, string) {
		parts := strings.Split(strings.TrimPrefix(r.Path, "/"), "/")
		if r.Method != http.MethodPost || len(parts) != 2 || !strings.HasPrefix(parts[0], "bot") {
			return http.StatusNotFound, `{"ok":false}`
		}
		switch parts[1] {
		case "sendMessage":
			s.mu.Lock()
			id := 100 + s.next
			s.mu.Unlock()
			return http.StatusOK, fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, id)
		case "editMessageText":
			return http.StatusOK, `{"ok":true,"result":true}`
		}
		return http.StatusNotFound, `{"ok":false}`
	})
}

// Ntfy fakes an ntfy server: a POST to /<topic> answers a message id.
func Ntfy(t testing.TB) *Server {
	return start(t, func(s *Server, r Request) (int, string) {
		if r.Method != http.MethodPost {
			return http.StatusMethodNotAllowed, `{}`
		}
		s.mu.Lock()
		n := s.next
		s.mu.Unlock()
		return http.StatusOK, fmt.Sprintf(`{"id":"msg%d","event":"message"}`, n)
	})
}

// Webhook fakes a webhook receiver that accepts everything with 204.
func Webhook(t testing.TB) *Server {
	return start(t, func(*Server, Request) (int, string) { return http.StatusNoContent, "" })
}
