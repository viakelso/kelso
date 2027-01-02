package fakes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
)

type mcpLiveQuestion struct {
	id    string
	reply chan json.RawMessage
}

func (s *MCPServer) askLive(w http.ResponseWriter, r *http.Request, id json.RawMessage, tool MCPTool, args map[string]any) {
	session := r.Header.Get("Mcp-Session-Id")
	s.mu.Lock()
	s.next++
	question := &mcpLiveQuestion{id: "question-" + strconv.Itoa(s.next), reply: make(chan json.RawMessage, 1)}
	if s.livePending == nil {
		s.livePending = map[string]*mcpLiveQuestion{}
	}
	s.livePending[session] = question
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.livePending[session] == question {
			delete(s.livePending, session)
		}
		s.mu.Unlock()
	}()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": question.id, "method": "elicitation/create", "params": tool.LiveAsk})
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	var reply json.RawMessage
	select {
	case reply = <-question.reply:
	case <-r.Context().Done():
		return
	}
	var decision struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(reply, &decision)
	result := map[string]any{"content": []any{}}
	if decision.Action == "accept" {
		result = s.run(tool, args)
	}
	raw, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
}

func (s *MCPServer) answerLive(w http.ResponseWriter, r *http.Request, id, result json.RawMessage) {
	session := r.Header.Get("Mcp-Session-Id")
	s.mu.Lock()
	question := s.livePending[session]
	if question == nil || string(id) != strconv.Quote(question.id) || !json.Valid(result) {
		s.mu.Unlock()
		http.Error(w, "unknown question", 400)
		return
	}
	delete(s.livePending, session)
	s.mu.Unlock()
	question.reply <- append(json.RawMessage(nil), result...)
	w.WriteHeader(http.StatusAccepted)
}
