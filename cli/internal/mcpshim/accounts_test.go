package mcpshim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testAccounts: github-work and github-oss with the aliases work and oss; jira without one; a label "home" that
// another account's alias would shadow.
func testAccounts() *Accounts {
	return NewAccounts([]Account{
		{ID: "con_work", GatewayRef: "github@github-work", LocalRef: "github@work"},
		{ID: "con_oss", GatewayRef: "github@github-oss", LocalRef: "github@oss"},
		{ID: "con_jira", GatewayRef: "jira@jira", LocalRef: "jira@jira"},
		{ID: "con_home", GatewayRef: "github@home", LocalRef: "github@home"},
		{ID: "con_x", GatewayRef: "github@x", LocalRef: "github@home"}, // its alias is another's label: left out
	})
}

func TestNewAccounts(t *testing.T) {
	a := testAccounts()
	if a.toLocal["github@github-work"] != "github@work" || a.toID["github@oss"] != "con_oss" || len(a.byID) != 2 {
		t.Fatalf("accounts %+v", a)
	}
	if NewAccounts([]Account{{ID: "con_jira", GatewayRef: "jira@jira", LocalRef: "jira@jira"}}) != nil {
		t.Fatal("no alias, yet a translation")
	}
	got := a.text("Accounts: github@github-oss (o), github@github-work (w). Default here: github@github-work. " +
		"Mail Alice.Tester@example.com; github@github-work2 stays.")
	want := "Accounts: github@oss (o), github@work (w). Default here: github@work. " +
		"Mail Alice.Tester@example.com; github@github-work2 stays."
	if got != want {
		t.Fatalf("text:\n%s\nwant\n%s", got, want)
	}
}

// TestAccountsInRequests: an alias in an account argument goes to the gateway as the connection id; a gateway
// reference, another argument, or a tool's own account input stays as it is.
func TestAccountsInRequests(t *testing.T) {
	s := &Shim{Accounts: testAccounts()}
	call := func(params string) map[string]any {
		msg := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":` + params + `}`)
		var env envelope
		if err := json.Unmarshal(msg, &env); err != nil {
			t.Fatal(err)
		}
		out, env2 := s.mapRequest(msg, env)
		var m, p map[string]any
		if err := json.Unmarshal(out, &m); err != nil || m["id"] != float64(7) || m["method"] != "tools/call" {
			t.Fatalf("message %s: %v", out, err)
		}
		if err := json.Unmarshal(env2.Params, &p); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(m["params"], any(p)) {
			t.Fatalf("envelope params %s differ from the message's %v", env2.Params, m["params"])
		}
		return p["arguments"].(map[string]any)
	}
	args := call(`{"name":"kelso_op_read","arguments":{"op":"github.issue.get","account":"github@work","input":{"account":"github@work"}}}`)
	if args["account"] != "con_work" || args["input"].(map[string]any)["account"] != "github@work" {
		t.Fatalf("class tool %v", args)
	}
	args = call(`{"name":"github_issue_get","arguments":{"account":"github@github-oss","number":1}}`)
	if args["account"] != "github@github-oss" {
		t.Fatalf("gateway reference %v", args)
	}
	// A tool whose op has an account input of its own: the gateway's argument is kelso_account.
	tools := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"x_member_add","inputSchema":{"type":"object","properties":{` +
		`"account":{"type":"string"},"kelso_account":{"type":"string","enum":["github@github-work","github@github-oss"],` +
		`"description":"github account. github@github-work = octo."}}}}]}}`
	listed := string(s.mapResponse(envelope{Method: "tools/list", ID: json.RawMessage("1")}, []byte(tools)))
	if !strings.Contains(listed, `"enum":["github@work","github@oss"]`) || !strings.Contains(listed, `github@work = octo.`) ||
		!strings.Contains(listed, `"account":{"type":"string"}`) {
		t.Fatalf("tools/list %s", listed)
	}
	args = call(`{"name":"x_member_add","arguments":{"account":"github@work","kelso_account":"github@oss"}}`)
	if args["account"] != "github@work" || args["kelso_account"] != "con_oss" {
		t.Fatalf("own account input %v", args)
	}
	msg := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)
	if out, _ := s.mapRequest(msg, envelope{Method: "tools/list"}); string(out) != string(msg) {
		t.Fatalf("tools/list request changed: %s", out)
	}
}

// TestAccountsInResults: a result's account, a refusal's choices and kelso_session_info's accounts name the
// profile's references; the data and accounts without an alias are left as they are.
func TestAccountsInResults(t *testing.T) {
	s := &Shim{Accounts: testAccounts()}
	call := envelope{Method: "tools/call", ID: json.RawMessage("1"), Params: json.RawMessage(`{"name":"kelso_op_read"}`)}
	sc := `{"status":"ok","account":{"ref":"github@github-work","id":"con_work","chosen_by":"named"},"data":{"body":"see github@github-work <b>"}}`
	line := `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":` + sc + `,"content":[{"type":"text","text":` + string(mustJSON(sc)) + `}]}}`
	var got struct {
		Result struct {
			StructuredContent map[string]any `json:"structuredContent"`
			Content           []struct{ Text string }
		} `json:"result"`
	}
	if err := json.Unmarshal(s.mapResponse(call, []byte(line)), &got); err != nil {
		t.Fatal(err)
	}
	if str(got.Result.StructuredContent, "account", "ref") != "github@work" ||
		str(got.Result.StructuredContent, "data", "body") != "see github@github-work <b>" {
		t.Fatalf("structuredContent %v", got.Result.StructuredContent)
	}
	var text map[string]any
	if err := json.Unmarshal([]byte(got.Result.Content[0].Text), &text); err != nil || str(text, "account", "ref") != "github@work" ||
		str(text, "data", "body") != "see github@github-work <b>" {
		t.Fatalf("text %s", got.Result.Content[0].Text)
	}

	// A refusal: the choices and the gateway's list of them in the line are translated; the title, the detail and
	// any other text, which may carry the service's words, are not, even where they name a gateway reference.
	problem := `{"code":"account_ambiguous","title":"Ambiguous on github@github-work","detail":"upstream said github@github-work <b>",` +
		`"choices":[{"ref":"github@github-oss","id":"con_oss","identity":"other"},{"ref":"github@github-work","id":"con_work","identity":"octo"}]}`
	refusalLine := "More than one account can run this op (upstream said github@github-work <b>). Accounts that can run it: " +
		"github@github-oss (other), github@github-work (octo). Call again with the account argument set to one of them."
	line = `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"structuredContent":{"status":"error","problem":` + problem +
		`},"content":[{"type":"text","text":` + string(mustJSON(refusalLine)) + `},` +
		`{"type":"text","text":` + string(mustJSON(problem)) + `}]}}`
	var refusal struct {
		Result struct {
			StructuredContent struct {
				Problem struct {
					Title, Detail string
					Choices       []struct{ Ref string }
				}
			} `json:"structuredContent"`
			Content []struct{ Text string }
		} `json:"result"`
	}
	out := s.mapResponse(call, []byte(line))
	if err := json.Unmarshal(out, &refusal); err != nil {
		t.Fatal(err)
	}
	p := refusal.Result.StructuredContent.Problem
	if p.Title != "Ambiguous on github@github-work" || p.Detail != "upstream said github@github-work <b>" ||
		len(p.Choices) != 2 || p.Choices[0].Ref != "github@oss" || p.Choices[1].Ref != "github@work" {
		t.Fatalf("problem %+v", p)
	}
	if want := "More than one account can run this op (upstream said github@github-work <b>). Accounts that can run it: " +
		"github@oss (other), github@work (octo). Call again with the account argument set to one of them."; refusal.Result.Content[0].Text != want {
		t.Fatalf("refusal line:\n%s\nwant\n%s", refusal.Result.Content[0].Text, want)
	}
	if !strings.Contains(refusal.Result.Content[1].Text, `"ref":"github@oss"`) ||
		!strings.Contains(refusal.Result.Content[1].Text, `"detail":"upstream said github@github-work <b>"`) {
		t.Fatalf("problem JSON text %s", refusal.Result.Content[1].Text)
	}
	if strings.Contains(string(out), `\u003c`) {
		t.Fatalf("the shim HTML-escaped what it re-encoded: %s", out)
	}
	// The gateway's own sentence is the one translated, at its place at the end of the line (before the call's
	// id): a copy of the same words earlier in the line, in a detail that quotes the service or the agent, stays.
	quoted := "Accounts that can run it: github@github-oss (other), github@github-work (octo). Call again with the account argument set to one of them."
	problem = `{"code":"account_unknown","title":"Unknown account","detail":` + string(mustJSON("upstream: "+quoted)) + `,` +
		`"choices":[{"ref":"github@github-oss","id":"con_oss","identity":"other"},{"ref":"github@github-work","id":"con_work","identity":"octo"}]}`
	refusalLine = "Unknown account (upstream: " + quoted + "). " + quoted + " Call cal_01HX."
	line = `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"structuredContent":{"status":"error","problem":` + problem +
		`},"content":[{"type":"text","text":` + string(mustJSON(refusalLine)) + `}]}}`
	if err := json.Unmarshal(s.mapResponse(call, []byte(line)), &refusal); err != nil {
		t.Fatal(err)
	}
	if want := "Unknown account (upstream: " + quoted + "). Accounts that can run it: github@oss (other), github@work (octo). " +
		"Call again with the account argument set to one of them. Call cal_01HX."; refusal.Result.Content[0].Text != want {
		t.Fatalf("refusal line with a quoted sentence:\n%s\nwant\n%s", refusal.Result.Content[0].Text, want)
	}
	if d := refusal.Result.StructuredContent.Problem.Detail; d != "upstream: "+quoted {
		t.Fatalf("detail %q", d)
	}
	// A line whose gateway sentence isn't at its place (only the detail has the words) is left as it came.
	refusalLine = "Unknown account (upstream: " + quoted + ")."
	line = `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"structuredContent":{"status":"error","problem":` + problem +
		`},"content":[{"type":"text","text":` + string(mustJSON(refusalLine)) + `}]}}`
	if err := json.Unmarshal(s.mapResponse(call, []byte(line)), &refusal); err != nil {
		t.Fatal(err)
	}
	if refusal.Result.Content[0].Text != refusalLine {
		t.Fatalf("a line without the gateway's sentence: %s", refusal.Result.Content[0].Text)
	}

	// Any other text is left alone, a reference in it included.
	held := `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"status":"approval_required","account":{"ref":"github@github-work","id":"con_work"}},` +
		`"content":[{"type":"text","text":"Held for a person's approval (‘Comment on a/b#1: \"see github@github-work\" · on github@github-work (octo)’)."}]}}`
	if out := string(s.mapResponse(call, []byte(held))); !strings.Contains(out, `see github@github-work\" · on github@github-work (octo)`) ||
		!strings.Contains(out, `"ref":"github@work"`) {
		t.Fatalf("held %s", out)
	}

	info := envelope{Method: "tools/call", ID: json.RawMessage("1"), Params: json.RawMessage(`{"name":"kelso_session_info"}`)}
	line = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"accounts":[{"service":"github","default":"github@github-work",` +
		`"accounts":[{"ref":"github@github-work","id":"con_work"},{"ref":"github@home","id":"con_home"}]},` +
		`{"service":"jira","accounts":[{"ref":"jira@jira","id":"con_jira"}]}]},"content":[{"type":"text","text":"Session."}]}}`
	infoOut := string(s.mapResponse(info, []byte(line)))
	if !strings.Contains(infoOut, `"default":"github@work"`) || !strings.Contains(infoOut, `"ref":"github@work"`) ||
		!strings.Contains(infoOut, `"ref":"github@home"`) || !strings.Contains(infoOut, `"ref":"jira@jira"`) {
		t.Fatalf("session info %s", infoOut)
	}

	ins := `{"jsonrpc":"2.0","id":1,"result":{"instructions":"Accounts: github@github-oss (other), github@github-work (octo)."}}`
	if out := string(s.mapResponse(envelope{Method: "initialize", ID: json.RawMessage("1")}, []byte(ins))); !strings.Contains(out,
		"Accounts: github@oss (other), github@work (octo).") {
		t.Fatalf("instructions %s", out)
	}
	for _, l := range []string{`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"github@github-work"}}`, `not json`} {
		if out := string(s.mapResponse(call, []byte(l))); out != l {
			t.Fatalf("%s changed: %s", l, out)
		}
	}
	if out := string((&Shim{}).mapResponse(call, []byte(line))); out != line {
		t.Fatal("no translation, yet the response changed")
	}
}

func str(v any, path ...string) string {
	for _, k := range path {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	s, _ := v.(string)
	return s
}

// TestAccountsLoadLazily: kelso mcp starts even when the connections can't be listed; the gateway's references are
// used until a later try succeeds, at most every accountsRetry.
func TestAccountsLoadLazily(t *testing.T) {
	var tries int
	fail := true
	s := &Shim{Log: io.Discard, LoadAccounts: func(context.Context) (*Accounts, error) {
		tries++
		if fail {
			return nil, errors.New("gateway unreachable")
		}
		return testAccounts(), nil
	}}
	ins := []byte(`{"jsonrpc":"2.0","id":1,"result":{"instructions":"Accounts: github@github-work (octo)."}}`)
	init := envelope{Method: "initialize", ID: json.RawMessage("1")}
	if out := string(s.mapResponse(init, ins)); out != string(ins) || tries != 1 {
		t.Fatalf("after a failed load: %s (%d tries)", out, tries)
	}
	s.mapResponse(init, ins)
	if tries != 1 {
		t.Fatalf("tried again within accountsRetry: %d tries", tries)
	}
	fail = false
	s.mu.Lock()
	s.accountsTried = time.Now().Add(-accountsRetry)
	s.mu.Unlock()
	if out := string(s.mapResponse(init, ins)); !strings.Contains(out, "github@work (octo)") || tries != 2 {
		t.Fatalf("after a successful load: %s (%d tries)", out, tries)
	}
	s.mapResponse(init, ins)
	if tries != 2 || s.LoadAccounts != nil {
		t.Fatalf("loaded again after success: %d tries", tries)
	}
}
