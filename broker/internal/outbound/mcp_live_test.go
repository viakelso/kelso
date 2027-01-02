package outbound_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

func TestALiveConfirmationCrossesTheRealOutboundOnce(t *testing.T) {
	for _, decline := range []bool{false, true} {
		t.Run(map[bool]string{false: "accept", true: "decline"}[decline], func(t *testing.T) {
			ms, err := state.EmbeddedManifests()
			if err != nil {
				t.Fatal(err)
			}
			w := newWorldManifests(t, ms)
			w.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
			t.Cleanup(w.exec.CloseServiceQuestions)
			con := w.mcpConnection("github", nil)
			if _, err := w.token(con, fakes.GitHubToken); err != nil {
				t.Fatal(err)
			}
			tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolWrite)
			tool.LiveAsk = json.RawMessage(`{"message":"Allow this exact call?","requestedSchema":{"type":"object","properties":{"decision":{"type":"string","enum":["ONCE","SAVED"]}},"required":["decision"]}}`)
			w.env.GitHubMCP.SetTool(tool)
			definition, _ := json.Marshal(tool)
			pin, err := manifest.ToolDefinitionHash(definition)
			if err != nil {
				t.Fatal(err)
			}
			args := `{"owner":"kelso-test","repo":"widgets","title":"synthetic"}`
			original := w.ctx
			ctx, cancel := context.WithCancel(original)
			w.ctx = ctx
			held := w.mcpExec(con, "github", tool.Name, "write", pin, args)
			cancel()
			w.ctx = original
			expect(t, held, brokerv1.ExecResult_OK, "")
			pending, err := mcpwire.ReadPending(held.Frame.GetMcp().GetResult())
			if err != nil {
				t.Fatal(err)
			}
			if w.env.GitHubMCP.CallCount(tool.Name) != 0 || w.env.GitHubMCP.OpenSessions() != 1 {
				t.Fatal("tool completed or session closed before the person answered")
			}
			choice := 0
			answer := mcpwire.Answer{Action: "accept", Choice: &choice}
			if decline {
				answer = mcpwire.Answer{Action: "decline"}
			}
			reply, err := (mcpwire.Reply{V: mcpwire.Protocol, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{answer}}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			result := w.mcpExecReply(con, "", "github", tool.Name, "write", pin, args, reply)
			expect(t, result, brokerv1.ExecResult_OK, "")
			before := len(w.env.Requests(fakes.HostGitHubMCP))
			duplicate := w.mcpExecReply(con, "", "github", tool.Name, "write", pin, args, reply)
			expect(t, duplicate, brokerv1.ExecResult_OK, "")
			if len(w.env.Requests(fakes.HostGitHubMCP)) != before {
				t.Fatal("duplicate answer sent another request")
			}
			wanted := 1
			if decline {
				wanted = 0
			}
			if w.env.GitHubMCP.CallCount(tool.Name) != wanted || w.env.GitHubMCP.OpenSessions() != 0 {
				t.Fatal("wrong effect or original session not closed")
			}
			calls, responses := 0, 0
			for _, request := range w.env.Requests(fakes.HostGitHubMCP) {
				var message struct {
					Method string          `json:"method"`
					Result json.RawMessage `json:"result"`
				}
				_ = json.Unmarshal(request.Body, &message)
				if message.Method == "tools/call" {
					calls++
				}
				if message.Result != nil {
					responses++
				}
			}
			if calls != 1 || responses != 1 {
				t.Fatal("the response was not a single answer on the original call")
			}
		})
	}
}
