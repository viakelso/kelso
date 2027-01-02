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

// MCPServers are a connector's remote MCP servers. A manifest writes one server as an object, several as a list.
type MCPServers []MCP

// UnmarshalJSON accepts one server or a list of them.
func (s *MCPServers) UnmarshalJSON(b []byte) error {
	dec := func(v any) error {
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		return d.Decode(v)
	}
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		var many []MCP
		if err := dec(&many); err != nil {
			return err
		}
		*s = many
		return nil
	}
	var one *MCP
	if err := dec(&one); err != nil {
		return err
	}
	*s = nil
	if one != nil {
		*s = MCPServers{*one}
	}
	return nil
}

// MarshalJSON writes one server as an object.
func (s MCPServers) MarshalJSON() ([]byte, error) {
	if len(s) == 1 {
		return json.Marshal(s[0])
	}
	return json.Marshal([]MCP(s))
}

// MaxMCPServers is how many MCP servers a connector may name: a listing asks each of them.
const MaxMCPServers = 16

// MCP is one remote MCP server of a connector.
type MCP struct {
	Confirmations *MCPConfirmations `json:"confirmations,omitempty"`

	// ID is the server's short name, needed as soon as the connector has a second one. The tools of a server with an ID
	// are written "<id>/<tool>" everywhere outside the server (ToolAddress); those of one without are written plainly.
	ID string `json:"id,omitempty"`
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
	// "own" says the sign-in is one of the connector's own OAuth variants with a second client, in the slot
	// brokerlocal.SlotMCPApp: for a service whose MCP servers take only a client of a special kind. Its credential is the
	// account's as the connection's own is, so the identity probe runs when it is entered, not at a renewal. Several servers
	// can share that sign-in. They never get the connection's own credential: without that sign-in a call is refused.
	Client string `json:"client,omitempty"`
	// OneClient (only with Client "own") names the config field by which whoever sets a connection up states that its one
	// client is of the special kind too. With the statement the servers get the connection's own credential and no second
	// one (ServerSlot). Nothing else has that effect: an empty slot doesn't. The servers of a connector agree on it.
	OneClient string `json:"one_client,omitempty"`
	// Scopes are the scopes the server's sign-in asks for when the owner names none; empty asks for every scope the
	// server lists. The server must list each one (the broker checks at sign-in).
	Scopes []string `json:"scopes,omitempty"`
	// Actor "person" says every tool call on the server speaks as a person, whatever the connection's own account
	// is (Slack's server takes user tokens only): "Send as you" applies to its outward tools. Empty: calls speak as
	// the connection's account. The servers of a connector agree on it: the connection is chosen before the tool is known.
	Actor string `json:"actor,omitempty"`
	// Tools "filtered" says that the content filter knows less about what the server's tools return than about kelso's own
	// operations (a mail server that leaves out the headers): while the connection holds sensitive text back, only
	// operations call them. Empty: whoever may use the connection may call the tools too.
	Tools string `json:"tools,omitempty"`
	// Daily is how many calls a day the service allows on this server (daily.go); nil when it names no such limit.
	Daily *DailyLimit `json:"daily,omitempty"`
}

// MCP.Client: the sign-in uses the connection's app client, or one of its own that somebody enters.
const (
	MCPClientApp = "app"
	MCPClientOwn = "own"
)

// OneClientStated is the only value of the config field that MCP.OneClient names.
const OneClientStated = "yes"

// MCPToolsFiltered is MCP.Tools for a server whose tools are closed while the connection holds sensitive text back.
const MCPToolsFiltered = "filtered"

// MCPAsPerson reports whether tool calls on the manifest's MCP servers speak as a person (MCP.Actor).
func (m *Manifest) MCPAsPerson() bool {
	return slices.ContainsFunc(m.MCP, func(s MCP) bool { return s.Actor == ActorPerson })
}

// ToolAddress is how kelso writes a tool of server id: in pins, patterns and calls. A tool
// name can't hold "/", so tools of the same name on two servers never share an address.
func ToolAddress(id, tool string) string {
	if id == "" {
		return tool
	}
	return id + "/" + tool
}

// SplitTool splits a tool's address (or a glob for one) into the server's id, "" without one, and the tool's name.
func SplitTool(address string) (id, tool string) {
	if id, tool, ok := strings.Cut(address, "/"); ok {
		return id, tool
	}
	return "", address
}

// ValidToolAddress reports whether s may be the address of a tool.
func ValidToolAddress(s string) bool {
	id, tool := SplitTool(s)
	return ValidToolName(tool) && (id == "" && !strings.HasPrefix(s, "/") || mcpServerID(id))
}

// mcpServerID reports whether s may be a server's id. "tools" is taken: "tools/list" is the listing (ToolsList).
func mcpServerID(s string) bool { return surfaceIDRE.MatchString(s) && s != "tools" }

// MCPServer returns the server with id ("" for the one without).
func (m *Manifest) MCPServer(id string) (*MCP, bool) {
	i := slices.IndexFunc(m.MCP, func(s MCP) bool { return s.ID == id })
	if i < 0 {
		return nil, false
	}
	return &m.MCP[i], true
}

// MCPServerName is how grants, approvals and the log name server s: the connector, followed by the server's id if it has one.
func (m *Manifest) MCPServerName(s *MCP) string {
	if s.ID == "" {
		return m.ID
	}
	return m.ID + "/" + s.ID
}

// MCPServerNamed returns the server that MCPServerName calls name.
func (m *Manifest) MCPServerNamed(name string) (*MCP, bool) {
	i := slices.IndexFunc(m.MCP, func(s MCP) bool { return m.MCPServerName(&s) == name })
	if i < 0 {
		return nil, false
	}
	return &m.MCP[i], true
}

// MCPAccountOrg is MCP.Account for a credential that acts as the organisation.
const MCPAccountOrg = "org"

// MCPMatch matches tool calls by the tool's address: one of Tools (NameGlobMatch, "*" any run of characters of the tool's
// name; the server's id is written out).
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

// CredentialSlot returns the slot the server takes. A server with a client of its own takes the sign-in made with that one only:
// the connection's credential belongs to a client that the service doesn't want there.
func (s *MCP) CredentialSlot() string {
	if s.Client == MCPClientOwn {
		return MCPSignIn
	}
	if s.Slot == "" {
		return brokerlocal.SlotDefault
	}
	return s.Slot
}

// OneClientField is the config field of m that MCP.OneClient names, "" without one. All servers of a connector name the same.
func OneClientField(m Manifest) string {
	if len(m.MCP) == 0 || m.MCP[0].Client != MCPClientOwn {
		return ""
	}
	return m.MCP[0].OneClient
}

// MarkedAppRule is the provider's rule by which agents will need, or need already, an OAuth app that is marked for them, nil
// without one: the rule leaves them only the MCP servers, and those take a client of their own.
func MarkedAppRule(m Manifest) *ProviderRule {
	if OneClientField(m) == "" {
		return nil
	}
	return m.WillForbid("", WayAPI) // a use that nobody stated counts as an agent's
}

// OneClientFor reports whether a connection with config states that its one client serves server s too (MCP.OneClient).
func (s *MCP) OneClientFor(config map[string]string) bool {
	return s.Client == MCPClientOwn && s.OneClient != "" && config[s.OneClient] == OneClientStated
}

// SlotFor is CredentialSlot for a connection with config: the connection's own credential where OneClientFor says so.
func (s *MCP) SlotFor(config map[string]string) string {
	if s.OneClientFor(config) {
		return brokerlocal.SlotDefault
	}
	return s.CredentialSlot()
}

// Accepts reports whether the server takes a credential of auth variant id.
func (s *MCP) Accepts(variant string) bool {
	return len(s.Variants) == 0 || slices.Contains(s.Variants, variant)
}

// MCPSignIn is the name of the slot a sign-in to an MCP server on the default slot fills, when the manifest's
// fence gives the server that slot.
const MCPSignIn = brokerlocal.SlotMCP

// SignInSlot returns the slot a sign-in to server s fills, separate from the connection's own credential: the
// server's own slot (mcp.slot), or, for a server on the default slot, MCPSignIn when the fence has it (the slot then
// holds the server's endpoint and its sign-in's token and registration endpoints). "" when the server has none. A
// credential in that slot is the MCP server's only: it is never the service API's, so no identity probe runs with it
// (PinChecked).
func (m *Manifest) SignInSlot(s *MCP) string {
	if slot := s.CredentialSlot(); slot != brokerlocal.SlotDefault {
		return slot
	}
	if _, ok := m.Fence[MCPSignIn]; ok {
		return MCPSignIn
	}
	return ""
}

// SlotsOf are the slots that a call of server s can use, the one it prefers first: a credential in the sign-in's own slot goes
// before the connection's. With one client explicitly stated in config, only the connection's slot is used.
func (m *Manifest) SlotsOf(s *MCP, config map[string]string) []string {
	if s.OneClientFor(config) {
		return []string{s.SlotFor(config)}
	}
	if slot := m.SignInSlot(s); slot != "" && slot != s.CredentialSlot() {
		return []string{slot, s.CredentialSlot()}
	}
	return []string{s.CredentialSlot()}
}

// ToolSlots are the slots that op can use if it calls a tool, as SlotsOf says them. nil is the connection's own.
func (m *Manifest) ToolSlots(op Op, config map[string]string) []string {
	if srv := m.ToolServer(op); srv != nil {
		return m.SlotsOf(srv, config)
	}
	return nil
}

// ToolServer is the server of op's tool, nil for an op without one.
func (m *Manifest) ToolServer(op Op) *MCP {
	for _, rt := range op.Routes {
		if rt.Tool == nil {
			continue
		}
		id, _ := SplitTool(rt.Tool.Name)
		if srv, ok := m.MCPServer(id); ok {
			return srv
		}
	}
	return nil
}

// MCPSignInServer returns the manifest's MCP server with a sign-in of its own, or nil. Lint allows more than one only if
// they share it (MCPClientOwn).
func (m *Manifest) MCPSignInServer() *MCP {
	for i := range m.MCP {
		if m.SignInSlot(&m.MCP[i]) != "" {
			return &m.MCP[i]
		}
	}
	return nil
}

// MCPSignInSlot returns the slot that the sign-in of MCPSignInServer fills, "" without one.
func (m *Manifest) MCPSignInSlot() string {
	if s := m.MCPSignInServer(); s != nil {
		return m.SignInSlot(s)
	}
	return ""
}

// MCPTokenSlot returns MCPSignInSlot if the credential there is one that only the MCP server takes, else "". With a client
// of its own (MCPClientOwn) the sign-in is one of the connector's, so its slot is like the default one: it has the
// connector's kinds of sign-in, and an identity probe checks the account when one is entered.
func (m *Manifest) MCPTokenSlot() string {
	if s := m.MCPSignInServer(); s != nil && s.Client != MCPClientOwn {
		if slot := m.SignInSlot(s); slot != brokerlocal.SlotDefault {
			return slot
		}
	}
	return ""
}

// MatchTool reports whether the pattern matches a call of the tool at address. The server has to be the same: "*" stands
// for tools of the server the glob names, so a pattern never describes a tool of another server.
func (p Pattern) MatchTool(address string) bool {
	if p.Match.MCP == nil {
		return false
	}
	server, tool := SplitTool(address)
	return slices.ContainsFunc(p.Match.MCP.Tools, func(g string) bool {
		s, name := SplitTool(g)
		return s == server && NameGlobMatch(name, tool)
	})
}

// ClassifyTool classifies a call of the tool at an address: the first of the manifest's patterns, then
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

// ValidToolGlob reports whether g may be a glob for tool addresses: "*" only in the tool's name.
func ValidToolGlob(g string) bool {
	id, tool := SplitTool(g)
	return !strings.Contains(id, "*") && ValidToolAddress(ToolAddress(id, strings.ReplaceAll(tool, "*", "x"))) && !strings.HasPrefix(g, "/")
}

// mcp lints the MCP servers, each alone (mcpServer) and together: ids that tell them apart, one sign-in and one actor.
func (l *linter) mcp() {
	servers := l.m.MCP
	if len(servers) == 0 {
		for i, p := range l.m.Patterns {
			if p.Match.MCP != nil {
				l.add(fmt.Sprintf("patterns[%d].match.mcp", i), "pattern_match", "the connector has no MCP server")
			}
		}
		return
	}
	if len(servers) > MaxMCPServers {
		l.add("mcp", "mcp_servers", "%d servers; at most %d", len(servers), MaxMCPServers)
	}
	seen := map[string]bool{}
	signIns := 0
	for i := range servers {
		s, at := &servers[i], "mcp"
		if len(servers) > 1 {
			at = fmt.Sprintf("mcp[%d]", i)
		}
		switch {
		case s.ID == "" && len(servers) > 1:
			l.add(at+".id", "mcp_id", "each of several servers has an id")
		case s.ID != "" && !mcpServerID(s.ID):
			l.add(at+".id", "mcp_id", "lower-case letters, digits and '_', starting with a letter, and not \"tools\"")
		case seen[s.ID]:
			l.add(at+".id", "mcp_id", "server %q appears twice", s.ID)
		}
		seen[s.ID] = true
		if l.m.SignInSlot(s) != "" {
			if signIns++; signIns > 1 && (s.Client != MCPClientOwn || servers[0].Client != MCPClientOwn) {
				l.add(at+".slot", "mcp_slot", "several servers share a sign-in of their own only with client %s", MCPClientOwn)
			}
		}
		if s.Actor != servers[0].Actor {
			l.add(at+".actor", "mcp_actor", "the same for every server of a connector")
		}
		if s.OneClient != servers[0].OneClient {
			l.add(at+".one_client", "mcp_one_client", "the same for every server of a connector")
		}
		l.mcpServer(at, s)
	}
}

// oneClient lints the config field of MCP.OneClient. It can only be stated: a default, or another value that counts, would
// send the connection's credential where nobody said that it may go.
func (l *linter) oneClient(at string, s *MCP) {
	if s.OneClient == "" {
		return
	}
	f, ok := l.m.ConfigField(s.OneClient)
	if s.Client != MCPClientOwn || !ok || f.Pattern != OneClientStated || !f.Optional || f.Default != "" || f.Description == "" ||
		slices.Contains(fenceConfig(l.m), s.OneClient) {
		l.add(at+".one_client", "mcp_one_client", "with client %s, an optional config field with the pattern %q, a description and no default, "+
			"which no fence template uses", MCPClientOwn, OneClientStated)
	}
}

// mcpServer lints one server: an https URL inside the fence of its slot, known variants and a valid header.
func (l *linter) mcpServer(at string, s *MCP) {
	l.dailyLimit(at+".daily", s.Daily)
	l.mcpConfirmations(at+".confirmations", s.Confirmations)
	if s.Tools != "" && s.Tools != MCPToolsFiltered {
		l.add(at+".tools", "mcp_tools", "%q: %q or nothing", s.Tools, MCPToolsFiltered)
	}
	slot, own := s.CredentialSlot(), l.m.SignInSlot(s)
	if !validIdent(slot) || brokerlocal.IsAppSlot(slot) {
		l.add(at+".slot", "mcp_slot", "a slot name other than app")
	}
	if !strings.HasPrefix(s.URL, "https://") {
		l.add(at+".url", "mcp_url", "an absolute https URL")
	} else if t, err := netguard.ParseURL(s.URL); err != nil {
		l.add(at+".url", "mcp_url", "an absolute https URL")
	} else {
		if !l.inFence(slot, t) {
			l.add(at+".url", "mcp_url", "not inside the fence of slot %q", slot)
		}
		if own != "" && own != slot && !l.inFence(own, t) {
			l.add(at+".url", "mcp_url", "not inside the fence of slot %q, the server's sign-in", own)
		}
	}
	for i, v := range s.Variants {
		if !slices.ContainsFunc(l.m.Auth.Variants, func(a AuthVariant) bool { return a.ID == v }) {
			l.add(fmt.Sprintf("%s.variants[%d]", at, i), "mcp_variant", "%q is not an auth variant", v)
		}
	}
	if s.Header != nil {
		l.header(at+".header", s.Header)
	}
	if s.Account != "" && s.Account != MCPAccountOrg {
		l.add(at+".account", "mcp_account", "empty or org")
	}
	if s.Account == MCPAccountOrg && own == "" {
		l.add(at+".account", "mcp_account", "the default slot's credential is the account's own")
	}
	l.oneClient(at, s)
	l.mcpSignIn(at, s, own)
}

// probeReaches lints that the account can be checked with a credential in slot: without it a sign-in there could be
// anybody's.
func (l *linter) probeReaches(at, slot string) {
	a := l.m.Account
	if a == nil {
		l.add(at, "mcp_client", "the connector has no identity probe, so nothing says whose sign-in it is")
		return
	}
	probes := []Probe{a.Probe}
	if a.Alt != nil {
		probes = append(probes, a.Alt.Probe)
	}
	for _, p := range probes {
		if t, err := netguard.ParseURL(p.URL); err != nil || !l.inFence(slot, t) {
			l.add(at, "mcp_client", "the identity probe needs an absolute url inside the fence of slot %q", slot)
		}
	}
}

// inFence reports whether t lies inside the fence of slot, with any value for the connection's config.
func (l *linter) inFence(slot string, t netguard.Target) bool {
	return slices.ContainsFunc(l.m.Fence[slot], func(tpl string) bool {
		e, err := fillTemplate(tpl, func(string) (string, error) { return "x", nil })
		return err == nil && brokerlocal.EntryHolds(e, t)
	})
}

// mcpSignIn lints what the server's sign-in takes: the app client (which needs a sign-in slot and an OAuth variant,
// whose client the app slot holds), its default scopes (plain scope tokens, each once, with a sign-in slot) and the
// actor (person, or empty).
func (l *linter) mcpSignIn(at string, s *MCP, own string) {
	switch {
	case s.Client != "" && s.Client != MCPClientApp && s.Client != MCPClientOwn:
		l.add(at+".client", "mcp_client", "empty, %s or %s", MCPClientApp, MCPClientOwn)
	case s.Client != "" && own == "":
		l.add(at+".client", "mcp_client", "the server has no sign-in slot")
	case s.Client != "" && !slices.ContainsFunc(l.m.Auth.Variants, func(a AuthVariant) bool { return a.OAuth != nil }):
		l.add(at+".client", "mcp_client", "the app client belongs to an OAuth variant, and the connector has none")
	}
	if s.Client == MCPClientOwn && (s.Slot != "" || own != MCPSignIn || s.Account != "" || len(s.Identity) > 0 || len(s.Scopes) > 0) {
		l.add(at+".client", "mcp_client", "%s is for a server that names no slot, with a fence for slot %s, and without account, "+
			"identity and scopes: the connector's OAuth variants say what to ask for", MCPClientOwn, MCPSignIn)
	}
	if s.Client == MCPClientOwn {
		l.probeReaches(at+".client", own)
	}
	if len(s.Scopes) > 0 && own == "" {
		l.add(at+".scopes", "mcp_scopes", "the server has no sign-in slot")
	}
	seen := map[string]bool{}
	for i, sc := range s.Scopes {
		if !scopeToken(sc) || seen[sc] {
			l.add(fmt.Sprintf("%s.scopes[%d]", at, i), "mcp_scopes", "one scope token, once")
		}
		seen[sc] = true
	}
	if s.Actor != "" && s.Actor != ActorPerson {
		l.add(at+".actor", "mcp_actor", "empty or %s", ActorPerson)
	}
	if len(s.Identity) > 0 {
		ok := own != "" && s.Account != MCPAccountOrg && l.m.Account != nil && len(s.Identity) == len(l.m.Account.ID)
		for _, p := range s.Identity {
			ok = ok && validPointer(p)
		}
		if !ok {
			l.add(at+".identity", "mcp_identity",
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
	if len(m.MCP) == 0 {
		out = append(out, "match.mcp: the connector has no MCP server")
	}
	if len(mm.Tools) == 0 {
		out = append(out, "match.mcp.tool: name at least one tool")
	}
	for _, g := range mm.Tools {
		if !ValidToolGlob(g) {
			out = append(out, fmt.Sprintf("match.mcp.tool: %q is not a tool name glob", g))
			continue
		}
		if id, _ := SplitTool(g); len(m.MCP) > 0 {
			if _, ok := m.MCPServer(id); !ok {
				out = append(out, fmt.Sprintf("match.mcp.tool: %q names no server of the connector", g))
			}
		}
	}
	return out
}
