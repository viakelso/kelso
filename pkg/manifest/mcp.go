package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/jcs"
	"viakelso.com/kelso/pkg/netguard"
)

// Remote vendor MCP servers (tier 2r; 09 Three tiers, 31 Custom MCP servers): a connector may declare the vendor's
// hosted MCP server. The broker is its MCP client: it holds the credential, sends each tool call (and each tool
// listing) itself over MCP's Streamable HTTP transport, and checks the call against the same manifest the gateway
// classified it with. A tool is classified like any request: the manifest's patterns (match.mcp), then the owner's,
// then the protocol default, which makes every tool an unknown write (31 Protocol defaults). The server's annotations
// (readOnlyHint, destructiveHint) are hints only: no class is ever taken from them.
//
// A tool is pinned by its definition hash (ToolDefinitionHash): the grant carries the hash the gateway's owner
// reviewed, and the broker refuses the call when the tool the server lists now hashes otherwise, so an approved
// class always describes the tool that runs.

// MCP is a connector's remote MCP server.
type MCP struct {
	// URL is the server's Streamable HTTP endpoint: an absolute https URL inside the fence of Slot.
	URL string `json:"url"`
	// Slot is the credential slot the server takes ("default" when empty): the connection's own sign-in when the
	// vendor's server accepts it, or a slot of its own for a credential only the MCP server takes. A server on the
	// default slot may also have a sign-in of its own: when the fence has a slot named MCPSignIn, the server's own
	// sign-in (or a token for it) fills that slot and is used while it is filled, and the connection's credential
	// otherwise (MCPSignInSlot).
	Slot string `json:"slot,omitempty"`
	// Variants lists the auth variants whose credential (the connection's own, in the default slot) the server
	// accepts; empty means every variant. A connection whose credential is another variant has no MCP server on it
	// (Jira Data Center's token on Atlassian's Cloud server). A credential in the server's own slot is not checked
	// against it.
	Variants []string `json:"variants,omitempty"`
	// Header is how the credential goes to the server when not as its variant says: Linear's API key goes to its
	// GraphQL API without a scheme, and to its MCP server as a bearer token.
	Header *HeaderAuth `json:"header,omitempty"`
	// Account "org" says the slot's credential belongs to the organisation, not to the pinned account, so no
	// identity probe runs with it (a workspace MCP token); empty means the account's own.
	Account string `json:"account,omitempty"`
	// Identity (slack 1.23.0) names who signed in to the server, by JSON pointers into its sign-in's token answer
	// (the code exchange), one for each pointer of account.id and in its order (Slack: team.id and user_id, as
	// auth.test's team_id and user_id). The broker refuses a sign-in whose account isn't the connection's pinned
	// account (account_mismatch), or whose answer names none, or on a connection with no account yet
	// (account_probe_failed). Empty: the sign-in's account isn't checked.
	Identity []string `json:"identity,omitempty"`
	// Client "app" says the server's sign-in uses the connection's app client (the app slot, the owner's own OAuth
	// app, which the connection's OAuth variants use too) instead of registering one: for a server whose
	// authorization server offers no dynamic client registration (Slack's). Empty: the sign-in registers a client.
	Client string `json:"client,omitempty"`
	// Scopes are the scopes the server's sign-in asks for when the owner names none; empty asks for every scope the
	// server lists. The server must list each one (the broker checks at sign-in).
	Scopes []string `json:"scopes,omitempty"`
	// Actor "person" says every tool call on the server speaks as a person, whatever the connection's own account
	// is (Slack's server takes user tokens only): "Send as you" applies to its outward tools. Empty: calls speak as
	// the connection's account.
	Actor string `json:"actor,omitempty"`
}

// MCPClientApp is MCP.Client for a sign-in with the connection's app client.
const MCPClientApp = "app"

// MCPAsPerson reports whether tool calls on the manifest's MCP server speak as a person (MCP.Actor).
func (m *Manifest) MCPAsPerson() bool { return m.MCP != nil && m.MCP.Actor == ActorPerson }

// MCPAccountOrg is MCP.Account for a credential that acts as the organisation.
const MCPAccountOrg = "org"

// MCPMatch matches tool calls by tool name: one of Tools (NameGlobMatch, "*" any run of characters).
type MCPMatch struct {
	Tools []string `json:"tool" yaml:"tool"`
}

// ToolOp is the audit op of a tool call (pkg/tlog EntryOp reads it as the mcp tier).
const ToolOp = "mcp.tool"

// MCPAnswerEncoded are the encoded fields of a tool's answer, wherever they sit in it: every "blob" (a resource's
// contents), and the "data" of image and audio content or of any object that declares a mimeType (a block under a
// type the spec doesn't name). They fail closed: a blob is read as an encoded value even where the spec wouldn't put
// one, and data that can't be base64 at all (NotEncoding: a space, a character outside its alphabet) is ordinary
// text, which the detectors read; data that looks like base64 but doesn't decode stays unreadable, withheld under a
// never_pass lock.
func MCPAnswerEncoded() []EncodedField {
	return []EncodedField{
		{Key: "data", Encoding: EncodingBase64, Plain: true,
			When: &EncodedWhen{Key: "type", Values: []string{"image", "audio"}}},
		{Key: "data", Encoding: EncodingBase64, Plain: true, When: &EncodedWhen{Key: "mimeType"}},
		{Key: "blob", Encoding: EncodingBase64},
	}
}

// ToolsList is the tool an mcp action names to list the server's tools: no tool can take the name (ValidToolName
// refuses "/"), and a grant's mcp action needs a tool.
const ToolsList = "tools/list"

// MCPSlot returns the slot the manifest's MCP server takes, or "" when there is none.
func (m *Manifest) MCPSlot() string {
	if m.MCP == nil {
		return ""
	}
	if m.MCP.Slot == "" {
		return brokerlocal.SlotDefault
	}
	return m.MCP.Slot
}

// MCPSignIn is the name of the slot a sign-in to an MCP server on the default slot fills, when the manifest's
// fence gives the server that slot.
const MCPSignIn = "mcp"

// MCPSignInSlot returns the slot a sign-in to the manifest's MCP server fills, separate from the connection's own
// credential: the server's own slot (mcp.slot), or, for a server on the default slot, MCPSignIn when the fence
// has it (the slot then holds the server's endpoint and its sign-in's token and registration endpoints). "" when
// the server has none. A credential in that slot is the MCP server's only: it is never the service API's, so no
// identity probe runs with it (PinChecked).
func (m *Manifest) MCPSignInSlot() string {
	s := m.MCPSlot()
	switch {
	case s == "":
		return ""
	case s != brokerlocal.SlotDefault:
		return s
	}
	if _, ok := m.Fence[MCPSignIn]; ok {
		return MCPSignIn
	}
	return ""
}

// MCPAccepts reports whether the MCP server takes a credential of auth variant id.
func (m *Manifest) MCPAccepts(variant string) bool {
	return m.MCP != nil && (len(m.MCP.Variants) == 0 || slices.Contains(m.MCP.Variants, variant))
}

// MatchTool reports whether the pattern matches a call of tool.
func (p Pattern) MatchTool(tool string) bool {
	if p.Match.MCP == nil {
		return false
	}
	return slices.ContainsFunc(p.Match.MCP.Tools, func(g string) bool { return NameGlobMatch(g, tool) })
}

// ClassifyTool classifies a call of tool on the manifest's MCP server: the first of the manifest's patterns, then
// the owner's (owner: the service's patterns in the policy), else the protocol default, an unknown write. An owner's
// read pattern is skipped: the broker doesn't know it and would refuse the read grant (31 The broker classifies too;
// owner read classes come with API definitions at the broker).
func (m *Manifest) ClassifyTool(tool string, owner []Pattern) Class {
	for _, p := range m.Patterns {
		if p.MatchTool(tool) {
			return PatternClassOf(p)
		}
	}
	for _, p := range owner {
		if p.As.Kind != KindRead && p.MatchTool(tool) {
			return PatternClassOf(p)
		}
	}
	return Class{Kind: KindWrite, By: ByDefault}
}

// toolDefinitionFields are the parts of a tool's definition its hash covers: what an agent and a reviewer read and
// what the server takes. Display-only fields (icons, _meta) are left out.
var toolDefinitionFields = []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations"}

// toolHashTag separates tool definition hashes from every other hash kelso computes.
const toolHashTag = "kelso-tool-v1"

// ToolDefinition returns the part of a tool's definition (as tools/list gives it) that kelso hashes, shows and
// passes on: the JCS form of the object with toolDefinitionFields only, and the tool's name from it. Everything else
// the server sends with a tool (icons, _meta, fields of later versions) is dropped, so nothing an agent or reviewer
// reads can change without changing the hash. A definition whose top level repeats a member name (in any spelling of
// its case: decoders differ on which one wins) is refused, as JCS refuses one in a nested value.
func ToolDefinition(def json.RawMessage) (json.RawMessage, string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(def, &obj); err != nil || obj == nil {
		return nil, "", errors.New("manifest: a tool definition is a JSON object")
	}
	if err := uniqueMembers(def); err != nil {
		return nil, "", err
	}
	keep := map[string]json.RawMessage{}
	for _, k := range toolDefinitionFields {
		if v, ok := obj[k]; ok {
			keep[k] = v
		}
	}
	var name string
	if err := json.Unmarshal(keep["name"], &name); err != nil {
		return nil, "", errors.New("manifest: a tool definition names the tool")
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return nil, "", err
	}
	c, err := jcs.Canonicalize(b)
	if err != nil {
		return nil, "", fmt.Errorf("manifest: tool definition: %w", err)
	}
	return c, name, nil
}

// uniqueMembers reports a member name the top level of a JSON object repeats, compared without case.
func uniqueMembers(obj json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(obj))
	if _, err := dec.Token(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		lk := strings.ToLower(k)
		if seen[lk] {
			return fmt.Errorf("manifest: a tool definition repeats %q", k)
		}
		seen[lk] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	return nil
}

// ToolDefinitionHash returns the SHA-256 of a tool's definition as tools/list gives it: ToolDefinition's form, after
// a tag. A change of any of toolDefinitionFields changes the hash; the hash of ToolDefinition's output is the same.
func ToolDefinitionHash(def json.RawMessage) ([]byte, error) {
	c, _, err := ToolDefinition(def)
	if err != nil {
		return nil, err
	}
	return toolHash(c), nil
}

func toolHash(c []byte) []byte {
	h := sha256.New()
	h.Write([]byte(toolHashTag))
	h.Write([]byte{0})
	h.Write(c)
	return h.Sum(nil)
}

// ToolHashString is a definition hash in the form pins are written: "sha256:" and lower-case hex.
func ToolHashString(h []byte) string { return documentPrefix + hex.EncodeToString(h) }

// ParseToolHash reads a pin written by ToolHashString.
func ParseToolHash(s string) ([]byte, bool) {
	if !validDocumentHash(s) {
		return nil, false
	}
	b, err := hex.DecodeString(strings.TrimPrefix(s, documentPrefix))
	return b, err == nil
}

// ValidToolName reports whether s may be an MCP tool name kelso passes on: the MCP specification's 1 to 128
// characters of letters, digits, "_", "-" and ".".
func ValidToolName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// mcp lints the MCP server: an https URL inside the fence of its slot, known variants, a valid header, and
// patterns that match tools only when there is a server.
func (l *linter) mcp() {
	s := l.m.MCP
	if s == nil {
		for i, p := range l.m.Patterns {
			if p.Match.MCP != nil {
				l.add(fmt.Sprintf("patterns[%d].match.mcp", i), "pattern_match", "the connector has no MCP server")
			}
		}
		return
	}
	slot := l.m.MCPSlot()
	if !validIdent(slot) || slot == brokerlocal.SlotApp {
		l.add("mcp.slot", "mcp_slot", "a slot name other than app")
	}
	t, err := netguard.ParseURL(s.URL)
	switch {
	case err != nil || !strings.HasPrefix(s.URL, "https://"):
		l.add("mcp.url", "mcp_url", "an absolute https URL")
	default:
		in := false
		for _, tpl := range l.m.Fence[slot] {
			e, err := fillTemplate(tpl, func(string) (string, error) { return "x", nil })
			if err == nil && brokerlocal.EntryHolds(e, t) {
				in = true
			}
		}
		if !in {
			l.add("mcp.url", "mcp_url", "not inside the fence of slot %q", slot)
		}
	}
	for i, v := range s.Variants {
		if !slices.ContainsFunc(l.m.Auth.Variants, func(a AuthVariant) bool { return a.ID == v }) {
			l.add(fmt.Sprintf("mcp.variants[%d]", i), "mcp_variant", "%q is not an auth variant", v)
		}
	}
	if s.Header != nil {
		l.header("mcp.header", s.Header)
	}
	if s.Account != "" && s.Account != MCPAccountOrg {
		l.add("mcp.account", "mcp_account", "empty or org")
	}
	if s.Account == MCPAccountOrg && l.m.MCPSignInSlot() == "" {
		l.add("mcp.account", "mcp_account", "the default slot's credential is the account's own")
	}
	l.mcpSignIn()
	if own := l.m.MCPSignInSlot(); own != "" && own != slot {
		// The sign-in slot of a server on the default slot: the server's endpoint is inside its fence too.
		in := false
		if t, err := netguard.ParseURL(s.URL); err == nil {
			for _, tpl := range l.m.Fence[own] {
				e, err := fillTemplate(tpl, func(string) (string, error) { return "x", nil })
				if err == nil && brokerlocal.EntryHolds(e, t) {
					in = true
				}
			}
		}
		if !in {
			l.add("mcp.url", "mcp_url", "not inside the fence of slot %q, the server's sign-in", own)
		}
	}
}

// mcpSignIn lints what the server's sign-in takes: the app client (which needs a sign-in slot and an OAuth variant,
// whose client the app slot holds), its default scopes (plain scope tokens, each once, with a sign-in slot) and the
// actor (person, or empty).
func (l *linter) mcpSignIn() {
	s, own := l.m.MCP, l.m.MCPSignInSlot()
	switch {
	case s.Client != "" && s.Client != MCPClientApp:
		l.add("mcp.client", "mcp_client", "empty or %s", MCPClientApp)
	case s.Client != "" && own == "":
		l.add("mcp.client", "mcp_client", "the server has no sign-in slot")
	case s.Client != "" && !slices.ContainsFunc(l.m.Auth.Variants, func(a AuthVariant) bool { return a.OAuth != nil }):
		l.add("mcp.client", "mcp_client", "the app client belongs to an OAuth variant, and the connector has none")
	}
	if len(s.Scopes) > 0 && own == "" {
		l.add("mcp.scopes", "mcp_scopes", "the server has no sign-in slot")
	}
	seen := map[string]bool{}
	for i, sc := range s.Scopes {
		if !scopeToken(sc) || seen[sc] {
			l.add(fmt.Sprintf("mcp.scopes[%d]", i), "mcp_scopes", "one scope token, once")
		}
		seen[sc] = true
	}
	if s.Actor != "" && s.Actor != ActorPerson {
		l.add("mcp.actor", "mcp_actor", "empty or %s", ActorPerson)
	}
	if len(s.Identity) > 0 {
		ok := own != "" && s.Account != MCPAccountOrg && l.m.Account != nil && len(s.Identity) == len(l.m.Account.ID)
		for _, p := range s.Identity {
			ok = ok && validPointer(p)
		}
		if !ok {
			l.add("mcp.identity", "mcp_identity",
				"JSON pointers into the sign-in's token answer, one per account.id pointer, on a sign-in slot whose account is the connection's")
		}
	}
}

// scopeToken reports whether s is one OAuth scope token (RFC 6749 3.3: printable ASCII without space, quote or
// backslash), at most 256 bytes.
func scopeToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// checkMCPMatch reports what is wrong with a pattern's MCP match.
func checkMCPMatch(m *Manifest, mm *MCPMatch) []string {
	var out []string
	if m.MCP == nil {
		out = append(out, "match.mcp: the connector has no MCP server")
	}
	if len(mm.Tools) == 0 {
		out = append(out, "match.mcp.tool: name at least one tool")
	}
	for _, g := range mm.Tools {
		if !ValidToolName(strings.ReplaceAll(g, "*", "x")) {
			out = append(out, fmt.Sprintf("match.mcp.tool: %q is not a tool name glob", g))
		}
	}
	return out
}
