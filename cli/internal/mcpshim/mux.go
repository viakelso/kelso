package mcpshim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Mux is `kelso mcp` for a folder that allows several profiles (34 kelso mcp with several profiles): one stdio MCP
// server in front of one relay per profile (a Shim, each with its own token, DPoP key, view and aliases). It merges
// what the relays list, names a tool by its profile only when two profiles share the name, routes every call to the
// relay of its profile under the tool's own name, and marks results and errors with the profile.
//
// The relays speak MCP over their own stdio pipes, so the Mux sees exactly what a single-profile server's client
// sees. Requests the Mux sends a relay carry ids of its own ("kelso-mux-<n>"), so ids of several relays and of the
// agent never meet; requests a relay sends the agent are relayed with ids mapped the same way.
type Mux struct {
	Profiles []MuxProfile
	Folder   string // the folder entry, as written, for the instructions
	Version  string // the CLI version, in serverInfo
	In       io.Reader
	Out      io.Writer
	Log      io.Writer

	outMu   sync.Mutex
	relays  []*muxRelay
	seq     uint64
	mu      sync.Mutex
	pending map[string]pendingReq // a request the Mux sent a relay, by its id
	// inflight are the agent's requests being answered, by their id (compact JSON), for cancellation.
	inflight map[string]*muxCall
	// fromRelay maps the ids the agent sees on relays' requests back to the relay and its id.
	fromRelay map[string]relayID
	// names is the tool and prompt naming of the last merged lists; stale after a relay's list changed.
	tools, prompts *naming
	// handles maps kelso-file: URIs named in a relay's results to the relay.
	handles map[string]*muxRelay
}

// MuxProfile is one profile the Mux serves.
type MuxProfile struct {
	Name string
	// Serve runs the profile's relay on in and out until in ends (Shim.Run).
	Serve func(ctx context.Context, in io.Reader, out io.Writer) error
	// Err is why the profile couldn't start (no relay); the instructions name it with Fix, the command that fixes it.
	Err error
	Fix string
}

// MetaProfile is the _meta key of a tool, prompt or result that names its profile.
const MetaProfile = "kelso/profile"

// maxToolName is the longest tool name MCP clients accept everywhere (the gateway's own rule, mcpserver.toolName).
const maxToolName = 64

type pendingReq struct {
	ch chan json.RawMessage
	r  *muxRelay
}

type muxRelay struct {
	name string
	w    *io.PipeWriter
	wmu  sync.Mutex
	done chan error
}

type relayID struct {
	r  *muxRelay
	id json.RawMessage
}

// muxCall is an agent's request in flight: the relays' requests it made, for its cancellation.
type muxCall struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	sent   []relayID
}

// naming is the exposed names of one list kind: by relay and original name, and back.
type naming struct {
	exposed map[string]map[string]string // relay → original → exposed
	back    map[string]relayName         // exposed → relay and original
}

type relayName struct {
	r    *muxRelay
	name string
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (m message) isRequest() bool  { return m.Method != "" && len(m.ID) > 0 && string(m.ID) != "null" }
func (m message) isResponse() bool { return m.Method == "" && len(m.ID) > 0 }

// Run serves until In ends or ctx is cancelled; then it answers the requests in flight and stops the relays.
func (m *Mux) Run(ctx context.Context) error {
	m.pending, m.inflight, m.fromRelay, m.handles = map[string]pendingReq{}, map[string]*muxCall{},
		map[string]relayID{}, map[string]*muxRelay{}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, p := range m.Profiles {
		if p.Err != nil || p.Serve == nil {
			continue
		}
		inR, inW := io.Pipe()
		r := &muxRelay{name: p.Name, w: inW, done: make(chan error, 1)}
		m.relays = append(m.relays, r)
		out := &lineSplitter{fn: func(line []byte) { m.fromRelayLine(r, line) }}
		serve := p.Serve
		go func() {
			err := serve(ctx, inR, out)
			_ = inR.CloseWithError(io.EOF)
			m.stopped(r)
			r.done <- err
		}()
	}
	var wg sync.WaitGroup
	err := m.readAgent(ctx, &wg)
	wg.Wait()
	for _, r := range m.relays {
		_ = r.w.Close()
	}
	for _, r := range m.relays {
		select {
		case rerr := <-r.done:
			if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, context.Canceled) {
				m.logf("kelso mcp: profile %s: %v", r.name, rerr)
			}
		case <-ctx.Done():
		}
	}
	return err
}

// readAgent reads the agent's messages until In ends.
func (m *Mux) readAgent(ctx context.Context, wg *sync.WaitGroup) error {
	rd := bufio.NewReaderSize(m.In, 64<<10)
	for {
		line, err := readLine(rd)
		if raw := bytes.TrimSpace(line); errors.Is(err, errTooLong) {
			m.writeError(nil, CodeInvalidRequest, "message too large", nil)
		} else if len(raw) > 0 {
			var msg message
			switch {
			case !json.Valid(raw):
				m.writeError(nil, CodeParseError, "parse error", nil)
			case raw[0] != '{' || json.Unmarshal(raw, &msg) != nil || msg.JSONRPC != "2.0":
				m.writeError(idOf(raw), CodeInvalidRequest, "invalid request", nil)
			default:
				m.fromAgent(ctx, wg, msg)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, errTooLong) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// fromAgent handles one message of the agent. A request that every relay must see first (initialize) is sent here,
// in read order, so what the agent sends after it reaches each relay after it; the rest is answered concurrently.
func (m *Mux) fromAgent(ctx context.Context, wg *sync.WaitGroup, msg message) {
	switch {
	case msg.isRequest():
		cctx, cancel := context.WithCancel(ctx)
		call := &muxCall{cancel: cancel}
		key := string(compact(msg.ID))
		m.mu.Lock()
		m.inflight[key] = call
		m.mu.Unlock()
		var sent []chan muxReply
		if msg.Method == "initialize" {
			sent = m.broadcast(call, msg.Method, msg.Params)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				cancel()
				m.mu.Lock()
				if m.inflight[key] == call {
					delete(m.inflight, key)
				}
				m.mu.Unlock()
			}()
			m.answer(cctx, call, msg, sent)
		}()
	case msg.isResponse():
		m.mu.Lock()
		to, ok := m.fromRelay[string(compact(msg.ID))]
		delete(m.fromRelay, string(compact(msg.ID)))
		m.mu.Unlock()
		if !ok {
			m.logf("kelso mcp: a response to no request; dropped")
			return
		}
		msg.ID = to.id
		m.forward(to.r, msg)
	case msg.Method == "notifications/cancelled":
		var p struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		m.mu.Lock()
		call := m.inflight[string(compact(p.RequestID))]
		m.mu.Unlock()
		if call == nil {
			return
		}
		call.mu.Lock()
		sent := append([]relayID(nil), call.sent...)
		call.mu.Unlock()
		for _, s := range sent {
			params := map[string]json.RawMessage{}
			_ = json.Unmarshal(msg.Params, &params)
			params["requestId"] = s.id
			m.forward(s.r, message{JSONRPC: "2.0", Method: msg.Method, Params: mustJSON(params)})
		}
		call.cancel()
	case msg.Method != "":
		for _, r := range m.relays {
			m.forward(r, msg)
		}
	}
}

// muxReply is a relay's response to a request the Mux sent it.
type muxReply struct {
	r      *muxRelay
	result json.RawMessage
	err    *rpcError
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

// answer answers one request of the agent.
func (m *Mux) answer(ctx context.Context, call *muxCall, msg message, sent []chan muxReply) {
	switch msg.Method {
	case "ping":
		m.writeResult(msg.ID, json.RawMessage("{}"))
	case "initialize", "server/discover":
		if sent == nil {
			sent = m.broadcast(call, msg.Method, msg.Params)
		}
		m.answerInitialize(ctx, msg, m.collect(ctx, sent))
	case "tools/list", "prompts/list":
		n, lists, err := m.merged(ctx, call, msg.Method, msg.Params)
		if err != nil {
			m.writeRPCError(msg.ID, err)
			return
		}
		key := strings.TrimSuffix(msg.Method, "/list")
		var items []json.RawMessage
		for _, r := range m.relays {
			for _, it := range lists[r] {
				items = append(items, exposeItem(it, r.name, n.exposed[r.name]))
			}
		}
		m.writeResult(msg.ID, mustJSON(map[string]any{key: nonNilRaw(items)}))
	case "resources/list", "resources/templates/list":
		_, lists, err := m.mergedRaw(ctx, call, msg.Method, msg.Params)
		if err != nil {
			m.writeRPCError(msg.ID, err)
			return
		}
		key := map[string]string{"resources/list": "resources", "resources/templates/list": "resourceTemplates"}[msg.Method]
		var items []json.RawMessage
		for _, r := range m.relays {
			items = append(items, lists[r]...)
		}
		m.writeResult(msg.ID, mustJSON(map[string]any{key: nonNilRaw(items)}))
	case "tools/call", "prompts/get":
		m.answerNamed(ctx, call, msg)
	case "resources/read", "resources/subscribe", "resources/unsubscribe":
		var p struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		m.mu.Lock()
		r := m.handles[p.URI]
		m.mu.Unlock()
		if r == nil {
			m.writeError(msg.ID, -32002, "unknown resource "+p.URI+": no profile's result named it", nil)
			return
		}
		m.relayTo(ctx, call, msg, r, msg.Params)
	case "completion/complete":
		var p struct {
			Ref struct {
				Type string `json:"type"`
				Name string `json:"name"`
				URI  string `json:"uri"`
			} `json:"ref"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		var r *muxRelay
		params := msg.Params
		if p.Ref.Type == "ref/prompt" {
			n, err := m.names(ctx, call, "prompts/list", msg.Params)
			if err != nil {
				m.writeRPCError(msg.ID, err)
				return
			}
			if rn, ok := n.back[p.Ref.Name]; ok {
				r = rn.r
				params = setPath(params, rn.name, "ref", "name")
			}
		} else {
			m.mu.Lock()
			r = m.handles[p.Ref.URI]
			m.mu.Unlock()
		}
		if r == nil {
			m.writeError(msg.ID, -32602, "completion/complete names nothing a profile serves", nil)
			return
		}
		m.relayTo(ctx, call, msg, r, params)
	case "logging/setLevel":
		// Every profile logs at the agent's level; the first answer is the agent's.
		replies := m.collect(ctx, m.broadcast(call, msg.Method, msg.Params))
		for _, rep := range replies {
			if rep.err == nil {
				m.writeResult(msg.ID, rep.result)
				return
			}
		}
		if len(replies) > 0 {
			m.writeRPCError(msg.ID, annotate(replies[0].err, replies[0].r.name))
			return
		}
		m.writeError(msg.ID, CodeGateway, "no profile is available", nil)
	default:
		// A method the mux doesn't route by name reaches no gateway: it might change state in every profile.
		m.writeError(msg.ID, -32601, "kelso mcp serves several profiles and doesn't route "+msg.Method, nil)
	}
}

// answerInitialize merges the relays' initialize (or server/discover) results.
func (m *Mux) answerInitialize(_ context.Context, msg message, replies []muxReply) {
	type initResult struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
		Instructions    string                     `json:"instructions"`
	}
	var (
		first   map[string]json.RawMessage
		version string
		caps    = map[string]json.RawMessage{}
		texts   []string
		failed  []string
	)
	for _, rep := range replies {
		if rep.err != nil {
			failed = append(failed, fmt.Sprintf("Profile %s is unavailable: %s.", rep.r.name, rep.err.Message))
			continue
		}
		var res initResult
		_ = json.Unmarshal(rep.result, &res)
		if first == nil {
			_ = json.Unmarshal(rep.result, &first)
			version = res.ProtocolVersion
		} else if res.ProtocolVersion != version {
			m.logf("kelso mcp: profile %s negotiated MCP %s, not %s", rep.r.name, res.ProtocolVersion, version)
		}
		for k, v := range res.Capabilities {
			caps[k] = mergeObjects(caps[k], v)
		}
		if strings.TrimSpace(res.Instructions) != "" {
			texts = append(texts, "Profile "+rep.r.name+": "+strings.TrimSpace(res.Instructions))
		}
	}
	if first == nil {
		if len(replies) > 0 && replies[0].err != nil {
			m.writeRPCError(msg.ID, annotate(replies[0].err, replies[0].r.name))
		} else {
			m.writeError(msg.ID, CodeGateway, "no profile is available: "+strings.Join(m.unavailable(), " "), nil)
		}
		return
	}
	var names []string
	for _, p := range m.Profiles {
		names = append(names, p.Name)
	}
	head := "kelso mcp: profiles " + strings.Join(names, ", ")
	if m.Folder != "" {
		head += " for folder " + m.Folder
	}
	head += ". A tool that several profiles serve is named <profile>_<tool> (kelso_approval_wait of profile " + names[0] +
		" is " + names[0] + "_kelso_approval_wait); every tool's description names its profile, and so does every result."
	parts := append([]string{head}, m.unavailable()...)
	parts = append(parts, failed...)
	parts = append(parts, texts...)
	first["capabilities"] = mustJSON(caps)
	first["instructions"] = mustJSON(strings.Join(parts, "\n\n"))
	first["serverInfo"] = mustJSON(map[string]string{"name": "kelso", "title": "kelso (profiles " + strings.Join(names, ", ") + ")",
		"version": m.Version})
	m.writeResult(msg.ID, mustJSON(first))
}

// unavailable says which profiles couldn't start and how to fix each.
func (m *Mux) unavailable() []string {
	var out []string
	for _, p := range m.Profiles {
		if p.Err == nil {
			continue
		}
		s := "Profile " + p.Name + " is unavailable: " + p.Err.Error()
		if p.Fix != "" {
			s += "; to fix: " + p.Fix
		}
		out = append(out, s+".")
	}
	return out
}

// answerNamed routes tools/call and prompts/get to the profile of the name.
func (m *Mux) answerNamed(ctx context.Context, call *muxCall, msg message) {
	list := map[string]string{"tools/call": "tools/list", "prompts/get": "prompts/list"}[msg.Method]
	var p struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	n, err := m.names(ctx, call, list, msg.Params)
	if err != nil {
		m.writeRPCError(msg.ID, err)
		return
	}
	rn, ok := n.back[p.Name]
	if !ok {
		kind := strings.TrimSuffix(list, "s/list")
		m.writeError(msg.ID, -32602, "unknown "+kind+" "+p.Name, nil)
		return
	}
	m.relayTo(ctx, call, msg, rn.r, setPath(msg.Params, rn.name, "name"))
}

// relayTo sends the agent's request to one relay and answers with its response, marked with the profile.
func (m *Mux) relayTo(ctx context.Context, call *muxCall, msg message, r *muxRelay, params json.RawMessage) {
	ch := m.send(call, r, msg.Method, params)
	var rep muxReply
	select {
	case rep = <-ch:
	case <-ctx.Done():
		m.writeError(msg.ID, CodeGateway, "cancelled", nil)
		return
	}
	if rep.err != nil {
		m.writeRPCError(msg.ID, annotate(rep.err, r.name))
		return
	}
	m.rememberHandles(r, rep.result)
	if msg.Method == "tools/call" {
		m.mu.Lock()
		var renamed map[string]string
		if m.tools != nil {
			renamed = m.tools.exposed[r.name]
		}
		m.mu.Unlock()
		rep.result = markResult(rep.result, r.name, renamed)
	}
	m.writeResult(msg.ID, rep.result)
}

// names returns the naming of a list kind, listing first when there is none (or a relay's list changed).
func (m *Mux) names(ctx context.Context, call *muxCall, list string, params json.RawMessage) (*naming, *rpcError) {
	m.mu.Lock()
	n := m.tools
	if list == "prompts/list" {
		n = m.prompts
	}
	m.mu.Unlock()
	if n != nil {
		return n, nil
	}
	n, _, err := m.merged(ctx, call, list, params)
	return n, err
}

// merged lists every relay's tools (or prompts), all pages, and names them.
func (m *Mux) merged(ctx context.Context, call *muxCall, method string, params json.RawMessage) (*naming, map[*muxRelay][]json.RawMessage, *rpcError) {
	_, lists, err := m.mergedRaw(ctx, call, method, params)
	if err != nil {
		return nil, nil, err
	}
	var order []string
	byName := map[string][]string{}
	for _, r := range m.relays {
		order = append(order, r.name)
		for _, it := range lists[r] {
			var x struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(it, &x)
			byName[r.name] = append(byName[r.name], x.Name)
		}
	}
	n := &naming{exposed: exposedNames(order, byName), back: map[string]relayName{}}
	for _, r := range m.relays {
		for orig, exp := range n.exposed[r.name] {
			n.back[exp] = relayName{r: r, name: orig}
		}
	}
	m.mu.Lock()
	if method == "tools/list" {
		m.tools = n
	} else {
		m.prompts = n
	}
	m.mu.Unlock()
	return n, lists, nil
}

// mergedRaw lists every relay's items of a list method, following each relay's cursor to its end. A relay that
// fails is left out (and logged) unless every relay fails.
func (m *Mux) mergedRaw(ctx context.Context, call *muxCall, method string, params json.RawMessage) (string, map[*muxRelay][]json.RawMessage, *rpcError) {
	key := map[string]string{"tools/list": "tools", "prompts/list": "prompts", "resources/list": "resources",
		"resources/templates/list": "resourceTemplates"}[method]
	params = setPath(params, nil, "cursor") // the agent's own cursor means nothing to the merged list
	lists := map[*muxRelay][]json.RawMessage{}
	var firstErr *rpcError
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range m.relays {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var items []json.RawMessage
			seen := map[string]bool{}
			p := params
			for {
				var rep muxReply
				select {
				case rep = <-m.send(call, r, method, p):
				case <-ctx.Done():
					return
				}
				if rep.err != nil {
					m.logf("kelso mcp: profile %s: %s failed: %s", r.name, method, rep.err.Message)
					mu.Lock()
					if firstErr == nil {
						firstErr = annotate(rep.err, r.name)
					}
					mu.Unlock()
					return
				}
				var page map[string]json.RawMessage
				_ = json.Unmarshal(rep.result, &page)
				var got []json.RawMessage
				_ = json.Unmarshal(page[key], &got)
				items = append(items, got...)
				var cursor string
				// A cursor seen before would list forever: the relay's list ends there.
				if json.Unmarshal(page["nextCursor"], &cursor) != nil || cursor == "" || seen[cursor] {
					break
				}
				seen[cursor] = true
				p = setPath(params, cursor, "cursor")
			}
			mu.Lock()
			lists[r] = items
			mu.Unlock()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return key, nil, &rpcError{Code: CodeGateway, Message: "cancelled"}
	}
	if len(lists) == 0 && firstErr != nil {
		return key, nil, firstErr
	}
	return key, lists, nil
}

// broadcast sends a request to every relay.
func (m *Mux) broadcast(call *muxCall, method string, params json.RawMessage) []chan muxReply {
	var out []chan muxReply
	for _, r := range m.relays {
		out = append(out, m.send(call, r, method, params))
	}
	return out
}

func (m *Mux) collect(ctx context.Context, chans []chan muxReply) []muxReply {
	var out []muxReply
	for _, ch := range chans {
		select {
		case rep := <-ch:
			out = append(out, rep)
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// send sends one request to a relay under an id of the Mux and returns where its response arrives.
func (m *Mux) send(call *muxCall, r *muxRelay, method string, params json.RawMessage) chan muxReply {
	m.mu.Lock()
	m.seq++
	id := mustJSON("kelso-mux-" + strconv.FormatUint(m.seq, 10))
	raw := make(chan json.RawMessage, 1)
	m.pending[string(id)] = pendingReq{ch: raw, r: r}
	m.mu.Unlock()
	if call != nil {
		call.mu.Lock()
		call.sent = append(call.sent, relayID{r: r, id: id})
		call.mu.Unlock()
	}
	out := make(chan muxReply, 1)
	go func() {
		line := <-raw
		var msg message
		_ = json.Unmarshal(line, &msg)
		rep := muxReply{r: r, result: msg.Result}
		if msg.Error != nil {
			rep.err = &rpcError{}
			if json.Unmarshal(msg.Error, rep.err) != nil {
				rep.err = &rpcError{Code: CodeGateway, Message: "the relay's error doesn't decode"}
			}
		}
		out <- rep
	}()
	if err := m.sendLine(r, message{JSONRPC: "2.0", ID: id, Method: method, Params: params}); err != nil {
		m.deliver(id, stoppedLine(id))
	}
	return out
}

// stoppedLine is the answer to a request whose relay has stopped.
func stoppedLine(id json.RawMessage) json.RawMessage {
	return mustJSON(map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{Code: CodeGateway, Message: "its relay has stopped"}})
}

// stopped answers every request still waiting on a relay that has ended.
func (m *Mux) stopped(r *muxRelay) {
	m.mu.Lock()
	var ids []string
	for id, p := range m.pending {
		if p.r == r {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.deliver(json.RawMessage(id), stoppedLine(json.RawMessage(id)))
	}
}

func (m *Mux) deliver(id json.RawMessage, line json.RawMessage) bool {
	m.mu.Lock()
	p, ok := m.pending[string(compact(id))]
	delete(m.pending, string(compact(id)))
	m.mu.Unlock()
	if ok {
		p.ch <- line
	}
	return ok
}

func (m *Mux) sendLine(r *muxRelay, msg message) error {
	b, err := marshal(msg)
	if err != nil {
		return err
	}
	r.wmu.Lock()
	defer r.wmu.Unlock()
	_, err = r.w.Write(append(b, '\n'))
	return err
}

// forward sends a message that expects no answer to a relay; a relay that stopped already failed its calls, so
// the message is only logged as lost.
func (m *Mux) forward(r *muxRelay, msg message) {
	if err := m.sendLine(r, msg); err != nil {
		m.logf("kelso mcp: profile %s: a message was not delivered: %v", r.name, err)
	}
}

// fromRelayLine handles one message a relay wrote.
func (m *Mux) fromRelayLine(r *muxRelay, line []byte) {
	var msg message
	if len(bytes.TrimSpace(line)) == 0 || json.Unmarshal(line, &msg) != nil {
		return
	}
	switch {
	case msg.isResponse():
		if !m.deliver(msg.ID, line) {
			m.logf("kelso mcp: profile %s answered a request it was not sent; dropped", r.name)
		}
	case msg.isRequest():
		// A request of the gateway to the agent (none today): relayed under an id of the Mux.
		m.mu.Lock()
		m.seq++
		id := mustJSON("kelso-mux-" + strconv.FormatUint(m.seq, 10))
		m.fromRelay[string(id)] = relayID{r: r, id: msg.ID}
		m.mu.Unlock()
		msg.ID = id
		m.writeMsg(msg)
	case msg.Method != "":
		if msg.Method == "notifications/tools/list_changed" || msg.Method == "notifications/prompts/list_changed" {
			m.mu.Lock()
			if strings.Contains(msg.Method, "tools") {
				m.tools = nil
			} else {
				m.prompts = nil
			}
			m.mu.Unlock()
		}
		if msg.Method == "notifications/cancelled" || msg.Method == "notifications/progress" {
			// They name a request by the Mux's id; the agent knows its own.
			msg.Params = m.agentRequestID(msg.Params)
		}
		m.writeMsg(msg)
	}
}

// agentRequestID rewrites params.requestId from a Mux id to the agent's id of the request it was sent for.
func (m *Mux) agentRequestID(params json.RawMessage) json.RawMessage {
	var p map[string]json.RawMessage
	if json.Unmarshal(params, &p) != nil || p["requestId"] == nil {
		return params
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for agentID, call := range m.inflight {
		call.mu.Lock()
		for _, s := range call.sent {
			if bytes.Equal(compact(s.id), compact(p["requestId"])) {
				p["requestId"] = json.RawMessage(agentID)
			}
		}
		call.mu.Unlock()
	}
	return mustJSON(p)
}

// fileURI matches a gateway's file handle (mcpserver.FileScheme). A handle belongs to the profile whose result first
// linked it (a resource_link or an embedded resource); text that names one moves nothing.
var fileURI = regexp.MustCompile(`kelso-file:[A-Za-z0-9_-]+`)

func (m *Mux) rememberHandles(r *muxRelay, result json.RawMessage) {
	var res struct {
		Content []struct {
			Type     string `json:"type"`
			URI      string `json:"uri"`
			Resource struct {
				URI string `json:"uri"`
			} `json:"resource"`
		} `json:"content"`
	}
	if json.Unmarshal(result, &res) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range res.Content {
		uri := c.URI
		if c.Type == "resource" {
			uri = c.Resource.URI
		} else if c.Type != "resource_link" {
			continue // text and data name handles too, but only the profile's own links are its handles
		}
		if fileURI.MatchString(uri) && fileURI.FindString(uri) == uri && m.handles[uri] == nil {
			m.handles[uri] = r
		}
	}
}

func (m *Mux) writeMsg(msg message) {
	b, err := marshal(msg)
	if err != nil {
		return
	}
	m.writeLine(b)
}

func (m *Mux) writeResult(id json.RawMessage, result json.RawMessage) {
	m.writeMsg(message{JSONRPC: "2.0", ID: id, Result: result})
}

func (m *Mux) writeRPCError(id json.RawMessage, e *rpcError) {
	if e == nil {
		e = &rpcError{Code: CodeGateway, Message: "failed"}
	}
	m.writeMsg(message{JSONRPC: "2.0", ID: id, Error: mustJSON(e)})
}

func (m *Mux) writeError(id json.RawMessage, code int, msg string, data any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	e := map[string]any{"code": code, "message": msg}
	if data != nil {
		e["data"] = data
	}
	m.writeMsg(message{JSONRPC: "2.0", ID: id, Error: mustJSON(e)})
}

func (m *Mux) writeLine(b []byte) {
	m.outMu.Lock()
	defer m.outMu.Unlock()
	_, _ = m.Out.Write(append(b, '\n'))
}

func (m *Mux) logf(format string, a ...any) {
	if m.Log != nil {
		m.outMu.Lock()
		defer m.outMu.Unlock()
		_, _ = fmt.Fprintf(m.Log, format+"\n", a...)
	}
}

// annotate names the profile in a relay's JSON-RPC error: its message starts with it, and data.profile is it.
func annotate(e *rpcError, profile string) *rpcError {
	out := &rpcError{Code: e.Code, Message: "profile " + profile + ": " + e.Message}
	var data map[string]json.RawMessage
	if len(e.Data) > 0 && json.Unmarshal(e.Data, &data) != nil {
		data = map[string]json.RawMessage{"detail": e.Data}
	}
	if data == nil {
		data = map[string]json.RawMessage{}
	}
	data["profile"] = mustJSON(profile)
	out.Data = mustJSON(data)
	return out
}

// exposeItem renames a listed tool or prompt, starts its description with its profile and names it in _meta.
func exposeItem(item json.RawMessage, profile string, exposed map[string]string) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(item, &obj) != nil {
		return item
	}
	var name, desc string
	_ = json.Unmarshal(obj["name"], &name)
	_ = json.Unmarshal(obj["description"], &desc)
	if e, ok := exposed[name]; ok {
		obj["name"] = mustJSON(e)
	}
	obj["description"] = mustJSON(strings.TrimSpace("(profile " + profile + ") " + desc))
	obj["_meta"] = withMeta(obj["_meta"], profile)
	return mustJSON(obj)
}

func withMeta(raw json.RawMessage, profile string) json.RawMessage {
	meta := map[string]json.RawMessage{}
	_ = json.Unmarshal(raw, &meta)
	if meta == nil {
		meta = map[string]json.RawMessage{}
	}
	meta[MetaProfile] = mustJSON(profile)
	return mustJSON(meta)
}

// markResult names the profile in a tool result: structuredContent.profile when the result has no such key,
// _meta, an error's text; and rewrites the names of the profile's renamed tools in its text.
func markResult(result json.RawMessage, profile string, renamed map[string]string) json.RawMessage {
	var res map[string]json.RawMessage
	if json.Unmarshal(result, &res) != nil {
		return result
	}
	var sc map[string]json.RawMessage
	if json.Unmarshal(res["structuredContent"], &sc) == nil && sc != nil {
		if _, has := sc["profile"]; !has {
			sc["profile"] = mustJSON(profile)
			res["structuredContent"] = mustJSON(sc)
		}
	}
	res["_meta"] = withMeta(res["_meta"], profile)
	var isErr bool
	_ = json.Unmarshal(res["isError"], &isErr)
	var content []map[string]json.RawMessage
	if json.Unmarshal(res["content"], &content) == nil {
		marked := false
		for _, c := range content {
			var typ, text string
			_ = json.Unmarshal(c["type"], &typ)
			if typ != "text" || json.Unmarshal(c["text"], &text) != nil {
				continue
			}
			text = renameWords(text, renamed)
			if isErr && !marked {
				text = "profile " + profile + ": " + text
				marked = true
			}
			c["text"] = mustJSON(text)
		}
		if content != nil {
			res["content"] = mustJSON(content)
		}
	}
	return mustJSON(res)
}

// renameWords replaces whole words (runs of tool-name characters) that are renamed tools.
func renameWords(s string, renamed map[string]string) string {
	if len(renamed) == 0 {
		return s
	}
	isWord := func(c byte) bool {
		return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if !isWord(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isWord(s[j]) {
			j++
		}
		w := s[i:j]
		if e, ok := renamed[w]; ok && e != w {
			w = e
		}
		b.WriteString(w)
		i = j
	}
	return b.String()
}

// exposedNames names each profile's tools (34 Naming). An exposed name belongs to the longest served profile whose
// <profile>_ begins it, or to none: so a name never passes from one profile to another as their lists change. A name
// only one profile has stays when it belongs to that profile or to none; any other (shared, or one that reads as
// another profile's) becomes <profile>_<name>, with more underscores while that is taken or reads as another
// profile's, and cut to maxToolName characters with a hash of the full name when longer.
func exposedNames(order []string, names map[string][]string) map[string]map[string]string {
	count := map[string]int{}
	for _, p := range order {
		seen := map[string]bool{}
		for _, n := range names[p] {
			if !seen[n] {
				count[n]++
				seen[n] = true
			}
		}
	}
	owner := func(name string) string {
		o := ""
		for _, q := range order {
			if strings.HasPrefix(name, q+"_") && len(q) > len(o) {
				o = q
			}
		}
		return o
	}
	keep := func(p, n string) bool { o := owner(n); return count[n] == 1 && (o == "" || o == p) }
	taken := map[string]bool{}
	for _, p := range order {
		for _, n := range names[p] {
			if keep(p, n) {
				taken[n] = true
			}
		}
	}
	out := map[string]map[string]string{}
	for _, p := range order {
		out[p] = map[string]string{}
		for _, n := range names[p] {
			if keep(p, n) {
				out[p][n] = n
				continue
			}
			for sep := "_"; ; sep += "_" {
				cand := p + sep + n
				if len(p)+len(sep) >= maxToolName-7 {
					// No room for the prefix (a profile name near the limit): a name of the hash alone, which
					// belongs to no profile.
					sum := sha256.Sum256([]byte(cand))
					cand = "t" + hex.EncodeToString(sum[:8])
					if !taken[cand] {
						out[p][n] = cand
						taken[cand] = true
						break
					}
					continue
				}
				if len(cand) > maxToolName {
					sum := sha256.Sum256([]byte(cand))
					cand = cand[:maxToolName-7] + "_" + hex.EncodeToString(sum[:3])
				}
				if !taken[cand] && owner(cand) == p {
					out[p][n] = cand
					taken[cand] = true
					break
				}
			}
		}
	}
	return out
}

// setPath sets (value non-nil) or removes (nil) a key, nested under path, in a JSON object of params.
func setPath(params json.RawMessage, value any, path ...string) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(params, &obj) != nil || obj == nil {
		obj = map[string]json.RawMessage{}
	}
	if len(path) == 0 {
		return params
	}
	if len(path) > 1 {
		obj[path[0]] = setPath(obj[path[0]], value, path[1:]...)
		return mustJSON(obj)
	}
	if value == nil {
		delete(obj, path[0])
	} else {
		obj[path[0]] = mustJSON(value)
	}
	return mustJSON(obj)
}

// mergeObjects merges two JSON objects key by key (the first's value wins); anything else keeps a.
func mergeObjects(a, b json.RawMessage) json.RawMessage {
	if a == nil {
		return b
	}
	var ma, mb map[string]json.RawMessage
	if json.Unmarshal(a, &ma) != nil || json.Unmarshal(b, &mb) != nil {
		return a
	}
	for k, v := range mb {
		if _, ok := ma[k]; !ok {
			ma[k] = v
		}
	}
	return mustJSON(ma)
}

func nonNilRaw(l []json.RawMessage) []json.RawMessage {
	if l == nil {
		return []json.RawMessage{}
	}
	return l
}

// lineSplitter is a relay's stdout: it hands each line to fn.
type lineSplitter struct {
	mu  sync.Mutex
	buf []byte
	fn  func([]byte)
}

func (l *lineSplitter) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.buf = append(l.buf, p...)
	var lines [][]byte
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, bytes.Clone(l.buf[:i]))
		l.buf = l.buf[i+1:]
	}
	l.mu.Unlock()
	for _, line := range lines {
		l.fn(line)
	}
	return len(p), nil
}
