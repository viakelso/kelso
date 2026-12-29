package mcpshim

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// Account names in MCP (24 Accounts in MCP, Aliases): the gateway names an account by its reference,
// service@label, while the profile may name it by a local alias from config.toml (github@work). Aliases are local
// to the CLI and never reach the gateway, so `kelso mcp` translates at the boundary: the references the gateway
// sends (account enums and their descriptions, the instructions, a result's account, a refusal's choices,
// kelso_session_info) come back as the profile's, and an account argument naming an alias goes to the gateway as
// the connection id. An account without an alias keeps the gateway's reference. Nothing else in a result changes:
// a service's data never passes through here.

// Account is one connection the profile can see: its id, the gateway's reference and the profile's.
type Account struct {
	ID         string
	GatewayRef string // service@label, or service@id without a label (the gateway's routing.Ref)
	LocalRef   string // the profile's reference (resolve.Accounts.Ref): service@alias when it has one alias
}

// Accounts translates account references between the gateway and the profile.
type Accounts struct {
	toLocal map[string]string // gateway reference → the profile's
	toID    map[string]string // the profile's reference → connection id
	byID    map[string]string // connection id → the profile's reference
}

// NewAccounts builds the translation for the accounts whose reference differs in the profile; nil when none does.
// A local reference that is also another account's gateway reference, or names two accounts, is left out: an
// agent's argument must name one account whichever side reads it.
func NewAccounts(list []Account) *Accounts {
	gateway := map[string]string{}
	local := map[string]int{}
	for _, a := range list {
		gateway[a.GatewayRef] = a.ID
		local[a.LocalRef]++
	}
	a := &Accounts{toLocal: map[string]string{}, toID: map[string]string{}, byID: map[string]string{}}
	for _, c := range list {
		if c.ID == "" || c.LocalRef == "" || c.LocalRef == c.GatewayRef || local[c.LocalRef] > 1 {
			continue
		}
		if id, ok := gateway[c.LocalRef]; ok && id != c.ID {
			continue
		}
		a.toLocal[c.GatewayRef], a.toID[c.LocalRef], a.byID[c.ID] = c.LocalRef, c.ID, c.LocalRef
	}
	if len(a.byID) == 0 {
		return nil
	}
	return a
}

// accountsRetry is how long the shim waits after a failed LoadAccounts before it tries again.
const accountsRetry = 30 * time.Second

// accountsTimeout bounds one LoadAccounts.
const accountsTimeout = 10 * time.Second

// accounts is the translation to use now: Accounts, built by LoadAccounts on first use. A failed load (the
// gateway unreachable for the listing) leaves the gateway's references in place until a later try succeeds; the
// server never fails to start over it.
func (s *Shim) accounts() *Accounts {
	s.mu.Lock()
	load := s.LoadAccounts
	if load == nil || (!s.accountsTried.IsZero() && time.Since(s.accountsTried) < accountsRetry) {
		a := s.Accounts
		s.mu.Unlock()
		return a
	}
	s.accountsTried = time.Now() // one load at a time: concurrent requests use what is there
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), accountsTimeout)
	defer cancel()
	a, err := load(ctx)
	s.mu.Lock()
	if err != nil {
		s.accountsTried = time.Now()
		a = s.Accounts
		s.mu.Unlock()
		s.logf("kelso mcp: can't list the accounts to name them by the profile's aliases (%v); using the gateway's "+
			"references for now", err)
		return a
	}
	s.Accounts, s.LoadAccounts = a, nil
	s.mu.Unlock()
	return a
}

// reRef matches an account reference in text: service@name, not ending in a dot (the end of a sentence).
var reRef = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9._-]*[A-Za-z0-9_-]`)

// text replaces the gateway's references in gateway-written text with the profile's.
func (a *Accounts) text(s string) string {
	return reRef.ReplaceAllStringFunc(s, func(ref string) string {
		if l, ok := a.toLocal[ref]; ok {
			return l
		}
		return ref
	})
}

// isAccountArg reports whether an argument name is the gateway's account argument (account, renamed
// kelso_account or kelso_account_<n> when the op's input has a property of that name).
func isAccountArg(name string) bool {
	return name == "account" || name == "kelso_account" || strings.HasPrefix(name, "kelso_account_")
}

// mapRequest translates the account argument of a tools/call that names an alias into the connection id. The
// tool's own "account" input property, when the gateway renamed its argument (s.ownAccount), is left alone.
func (s *Shim) mapRequest(msg []byte, env envelope) ([]byte, envelope) {
	a := s.accounts()
	if a == nil || env.Method != "tools/call" {
		return msg, env
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(env.Params, &params) != nil {
		return msg, env
	}
	var name string
	_ = json.Unmarshal(params["name"], &name)
	var args map[string]json.RawMessage
	if json.Unmarshal(params["arguments"], &args) != nil || args == nil {
		return msg, env
	}
	s.mu.Lock()
	own := s.ownAccount[name]
	s.mu.Unlock()
	changed := false
	for k, raw := range args {
		if !isAccountArg(k) || (k == "account" && own) {
			continue
		}
		var v string
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		if id, ok := a.toID[v]; ok {
			args[k], changed = mustJSON(id), true
		}
	}
	if !changed {
		return msg, env
	}
	params["arguments"] = mustJSON(args)
	var m map[string]json.RawMessage
	if json.Unmarshal(msg, &m) != nil {
		return msg, env
	}
	env.Params = mustJSON(params)
	m["params"] = env.Params
	out, err := marshal(m)
	if err != nil {
		return msg, env
	}
	return out, env
}

// mapResponse translates the gateway's references in a response to the profile's: the instructions, the account
// arguments of the tool list, and a tool result's account, choices and (kelso_session_info) accounts.
func (s *Shim) mapResponse(env envelope, line []byte) []byte {
	a := s.accounts()
	if a == nil {
		return line
	}
	var msg map[string]json.RawMessage
	if json.Unmarshal(line, &msg) != nil || msg["result"] == nil {
		return line
	}
	var res map[string]json.RawMessage
	if json.Unmarshal(msg["result"], &res) != nil {
		return line
	}
	switch env.Method {
	case "initialize", "server/discover":
		var ins string
		if json.Unmarshal(res["instructions"], &ins) != nil {
			return line
		}
		// The gateway keeps its text within MaxInstructions-MaxNotice; longer aliases mustn't push it over.
		if mapped := a.text(ins); len(mapped) <= max(len(ins), MaxInstructions-MaxNotice) {
			res["instructions"] = mustJSON(mapped)
		}
	case "tools/list":
		var tools []map[string]json.RawMessage
		if json.Unmarshal(res["tools"], &tools) != nil {
			return line
		}
		for _, t := range tools {
			s.mapTool(a, t)
		}
		res["tools"] = mustJSON(tools)
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(env.Params, &p)
		a.mapResult(p.Name, res)
	default:
		return line
	}
	msg["result"] = mustJSON(res)
	out, err := marshal(msg)
	if err != nil {
		return line
	}
	return out
}

// mapTool translates a tool's account arguments (enum and description) and notes whether its "account" property
// is the op's own: the gateway renamed its argument kelso_account(_<n>), and "account" is never translated.
func (s *Shim) mapTool(a *Accounts, t map[string]json.RawMessage) {
	var name string
	_ = json.Unmarshal(t["name"], &name)
	var schema map[string]json.RawMessage
	if json.Unmarshal(t["inputSchema"], &schema) != nil || schema == nil {
		return
	}
	var props map[string]json.RawMessage
	if json.Unmarshal(schema["properties"], &props) != nil || props == nil {
		return
	}
	own := false
	for k := range props {
		own = own || (isAccountArg(k) && k != "account")
	}
	_, hasAccount := props["account"]
	own = own && hasAccount
	if own {
		s.mu.Lock()
		if s.ownAccount == nil {
			s.ownAccount = map[string]bool{}
		}
		s.ownAccount[name] = true
		s.mu.Unlock()
	}
	for k, raw := range props {
		if !isAccountArg(k) || (k == "account" && own) {
			continue
		}
		var p map[string]json.RawMessage
		if json.Unmarshal(raw, &p) != nil || p == nil {
			continue
		}
		var enum []string
		if json.Unmarshal(p["enum"], &enum) == nil && enum != nil {
			for i, e := range enum {
				if l, ok := a.toLocal[e]; ok {
					enum[i] = l
				}
			}
			p["enum"] = mustJSON(enum)
		}
		// The argument's description is the gateway's own text (the references, their identities, the default).
		var desc string
		if json.Unmarshal(p["description"], &desc) == nil && desc != "" {
			p["description"] = mustJSON(a.text(desc))
		}
		props[k] = mustJSON(p)
	}
	schema["properties"] = mustJSON(props)
	t["inputSchema"] = mustJSON(schema)
}

// mapResult translates a tools/call result: structuredContent's account and a refusal's choices (and the accounts
// of kelso_session_info), the text blocks that repeat them as JSON, and in the refusal line only the list of
// choices the gateway wrote ("Accounts that can run it: …"). Everything else stays as it came, the problem's
// title and detail and any other text included: they may carry the service's words, which are never rewritten.
func (a *Accounts) mapResult(tool string, res map[string]json.RawMessage) {
	var sc map[string]json.RawMessage
	if json.Unmarshal(res["structuredContent"], &sc) != nil || sc == nil {
		return
	}
	origSC := compactJSON(res["structuredContent"])
	origProblem := compactJSON(sc["problem"])
	if acc := a.mapAccountObject(sc["account"]); acc != nil {
		sc["account"] = acc
	}
	var oldChoices, newChoices string
	if p, before, after := a.mapProblem(sc["problem"]); p != nil {
		sc["problem"], oldChoices, newChoices = p, before, after
	}
	if tool == ToolSessionInfo {
		if accts := a.mapSessionAccounts(sc["accounts"]); accts != nil {
			sc["accounts"] = accts
		}
	}
	newSC := mustJSON(sc)
	res["structuredContent"] = newSC
	var content []map[string]json.RawMessage
	if json.Unmarshal(res["content"], &content) != nil {
		return
	}
	for _, c := range content {
		var typ, text string
		_ = json.Unmarshal(c["type"], &typ)
		if typ != "text" || json.Unmarshal(c["text"], &text) != nil {
			continue
		}
		switch t := []byte(text); {
		case origSC != nil && bytes.Equal(compactJSON(t), origSC):
			c["text"] = mustJSON(string(newSC))
		case origProblem != nil && bytes.Equal(compactJSON(t), origProblem):
			c["text"] = mustJSON(string(sc["problem"]))
		case oldChoices != "" && oldChoices != newChoices:
			if mapped, ok := replaceChoices(text, oldChoices, newChoices); ok {
				c["text"] = mustJSON(mapped)
			}
		}
	}
	res["content"] = mustJSON(content)
}

// The gateway's sentence listing a refusal's choices (gateway/internal/mcpserver line): it follows the title and
// detail, and only the call's id (" Call cal_….") may come after it.
const (
	choicesLead = " Accounts that can run it: "
	choicesTail = ". Call again with the account argument set to one of them."
)

// reCallTail is what may follow the choices sentence at the end of a refusal line: the call's id.
var reCallTail = regexp.MustCompile(`^(?: Call [A-Za-z0-9_-]+\.)?$`)

// replaceChoices replaces the list of choices in the gateway's own sentence of a refusal line, found at its place:
// the last one, followed by nothing but the call's id. An earlier copy of the same words (the problem's title or
// detail, which may quote the service or the agent) is never touched; false when the line has no such sentence.
func replaceChoices(line, before, after string) (string, bool) {
	old := choicesLead + before + choicesTail
	i := strings.LastIndex(line, old)
	if i < 0 || !reCallTail.MatchString(line[i+len(old):]) {
		return line, false
	}
	return line[:i] + choicesLead + after + choicesTail + line[i+len(old):], true
}

// mapAccountObject sets an {id, ref, …} object's ref to the profile's; nil when it has none to set.
func (a *Accounts) mapAccountObject(raw json.RawMessage) json.RawMessage {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return nil
	}
	var id string
	_ = json.Unmarshal(o["id"], &id)
	l, ok := a.byID[id]
	if !ok {
		return nil
	}
	o["ref"] = mustJSON(l)
	return mustJSON(o)
}

// mapProblem translates a refusal's choices; it returns the problem and the list of choices as the gateway's line
// writes it, before and after. Title and detail are left as they are.
func (a *Accounts) mapProblem(raw json.RawMessage) (json.RawMessage, string, string) {
	var p map[string]json.RawMessage
	if json.Unmarshal(raw, &p) != nil || p == nil {
		return nil, "", ""
	}
	var choices []json.RawMessage
	if json.Unmarshal(p["choices"], &choices) != nil || len(choices) == 0 {
		return nil, "", ""
	}
	before, after := make([]string, 0, len(choices)), make([]string, 0, len(choices))
	for i, c := range choices {
		before = append(before, choiceText(c))
		if m := a.mapAccountObject(c); m != nil {
			choices[i] = m
		}
		after = append(after, choiceText(choices[i]))
	}
	p["choices"] = mustJSON(choices)
	return mustJSON(p), strings.Join(before, ", "), strings.Join(after, ", ")
}

// choiceText is a choice as the gateway's refusal line names it: "github@work (octo-work)".
func choiceText(raw json.RawMessage) string {
	var c struct {
		Ref      string `json:"ref"`
		Identity string `json:"identity"`
	}
	_ = json.Unmarshal(raw, &c)
	if c.Identity == "" {
		return c.Ref
	}
	return c.Ref + " (" + c.Identity + ")"
}

// mapSessionAccounts translates kelso_session_info's accounts: per service, each account's ref and the default.
func (a *Accounts) mapSessionAccounts(raw json.RawMessage) json.RawMessage {
	var services []map[string]json.RawMessage
	if json.Unmarshal(raw, &services) != nil || len(services) == 0 {
		return nil
	}
	for _, svc := range services {
		var accts []json.RawMessage
		if json.Unmarshal(svc["accounts"], &accts) == nil {
			for i, acct := range accts {
				if m := a.mapAccountObject(acct); m != nil {
					accts[i] = m
				}
			}
			svc["accounts"] = mustJSON(accts)
		}
		var d string
		if json.Unmarshal(svc["default"], &d) == nil {
			if l, ok := a.toLocal[d]; ok {
				svc["default"] = mustJSON(l)
			}
		}
	}
	return mustJSON(services)
}

func compactJSON(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	var out bytes.Buffer
	if json.Compact(&out, b) != nil {
		return nil
	}
	return out.Bytes()
}
