package fakes

// The Slack fake's change script and socket mode (23 Near real time).
//
// Scripted changes (Script.At) become visible in the Web API when the script clock reaches them:
//
//	ChangeMessage, ChangeCreate  a new message in Target (a channel id); Data: text, user (default SlackUserID),
//	                             bot_id (then no user), subtype, thread_ts (a reply that stays in its thread unless
//	                             subtype is thread_broadcast). ID, when set, is the ts; otherwise the ts is the
//	                             change's time (Unix seconds and microseconds), made unique within the channel.
//	                             With Data socket_only true the message is pushed on the socket and never stored:
//	                             the Web API answers as if it didn't exist, so a test that sees it knows the socket
//	                             carried it (it can't be edited or deleted).
//	ChangeComment                a reply in the thread of message ID (or Data thread_ts).
//	ChangeUpdate                 message ID's text becomes Data text; edited is set.
//	ChangeDelete                 message ID is removed.
//	ChangeReact                  a user (Data "user") adds the reaction Data "emoji" to message ID, or takes it back
//	                             (Data "remove": true).
//
// Socket mode: apps.connections.open (an app-level token with connections:write) returns a single-use
// wss://HostSlackSocket/link/?ticket=… URL. The socket says hello, then pushes one events_api envelope per applied
// change the app can see: message events for new messages and replies, message_changed and message_deleted for
// edits and deletions. Like Slack, the fake delivers each envelope once per app, to one of its open sockets (the
// oldest), and names in payload.authorizations one installation the event is visible to: the bot's (bot events, in
// every conversation the bot user is a member of), else a user's who installed the app and for whom the app
// subscribes to message.im and message.mpim on behalf of users (SetUserEvents; only in the direct conversations
// that user is a member of). SetNamedFirst makes another visible installation the one named. Clients acknowledge
// with {"envelope_id": …}; Acks lists them. Disconnect sends Slack's disconnect message and closes;
// DropSlackSockets closes without one.

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 fixes SHA-1 for Sec-WebSocket-Accept
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func init() { Hosts = append(Hosts, HostSlackSocket) }

// slackSocket is one open socket-mode connection.
type slackSocket struct {
	conn net.Conn
	app  string     // the app of the token that opened it
	seq  int        // the order it opened in: envelopes go to the app's oldest open socket
	mu   sync.Mutex // serialises frames
}

func (c *slackSocket) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeWSText(c.conn, b)
}

// scripted wires the change script to the fake; handler calls it once Env has set Script.
func (s *Slack) scripted() {
	if s.Script != nil && s.Script.Apply == nil {
		s.Script.Apply = s.apply
	}
}

// apply makes one scripted change visible and pushes it to the open sockets.
func (s *Slack) apply(c Change) {
	s.mu.Lock()
	ev, named, ok := s.applyLocked(c)
	var sock *slackSocket
	var envID string
	if ok {
		for _, sk := range s.sockets {
			if sk.app == SlackAppID && (sock == nil || sk.seq < sock.seq) {
				sock = sk
			}
		}
		s.nextEnv++
		envID = fmt.Sprintf("env-%06d", s.nextEnv)
	}
	s.mu.Unlock()
	if !ok || sock == nil {
		return
	}
	env := map[string]any{"envelope_id": envID, "type": "events_api", "accepts_response_payload": false,
		"payload": map[string]any{"type": "event_callback", "team_id": SlackTeamID, "api_app_id": SlackAppID,
			"authorizations": []any{map[string]any{"team_id": SlackTeamID, "user_id": named, "is_bot": named == SlackBotUserID,
				"is_enterprise_install": false}},
			"event_context": "EC" + strings.ReplaceAll(envID, "-", ""),
			"event_id":      "Ev" + strings.ReplaceAll(envID, "-", ""), "event": ev}}
	if sock.send(env) != nil {
		s.closeSlackSocket(sock.conn)
	}
}

// SetUserEvents makes the app subscribe to message.im and message.mpim on behalf of users (Slack's "Subscribe to
// events on behalf of users"), for the users given, in that order: the users who installed the app. None (the
// default) is a bot-only app.
func (s *Slack) SetUserEvents(users ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userEvents = slices.Clone(users)
}

// SetNamedFirst makes the installation of user (a user id, or SlackBotUserID) the one an envelope's authorizations
// name whenever it can see the event; "" restores the default (the bot, then the users in SetUserEvents order).
func (s *Slack) SetNamedFirst(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.namedFirst = user
}

// visibleTo returns the installations that see an event in ch, in the order Slack's fake names them: the bot (bot
// events, where the bot user is a member), then each user of SetUserEvents who is a member of a direct
// conversation; SetNamedFirst moves its installation to the front.
func (s *Slack) visibleTo(ch *SlackChannel) []string {
	var out []string
	if slices.Contains(ch.members, SlackBotUserID) {
		out = append(out, SlackBotUserID)
	}
	if ch.IsIM || ch.IsMPIM {
		for _, u := range s.userEvents {
			if slices.Contains(ch.members, u) {
				out = append(out, u)
			}
		}
	}
	if i := slices.Index(out, s.namedFirst); i > 0 {
		first := out[i]
		out = append([]string{first}, slices.Delete(out, i, i+1)...)
	}
	return out
}

func dataString(d map[string]any, k string) string {
	v, _ := d[k].(string)
	return v
}

// applyLocked applies c under s.mu and returns the event to push and the installation its authorizations name, if
// an installation of the app can see it.
func (s *Slack) applyLocked(c Change) (map[string]any, string, bool) {
	var ch *SlackChannel
	for _, x := range s.channels {
		if x.ID == c.Target {
			ch = x
		}
	}
	if ch == nil {
		return nil, "", false
	}
	// channel_type as Slack's message events give it: channel, group (a private channel), im or mpim.
	event := map[string]any{"type": "message", "channel": ch.ID,
		"channel_type": map[string]string{"public_channel": "channel", "private_channel": "group", "im": "im",
			"mpim": "mpim"}[conversationType(ch)]}
	switch c.Kind {
	case ChangeMessage, ChangeCreate, ChangeComment:
		m := SlackMessage{Type: "message", Text: dataString(c.Data, "text"), Subtype: dataString(c.Data, "subtype"),
			ThreadTS: dataString(c.Data, "thread_ts"), User: dataString(c.Data, "user"), BotID: dataString(c.Data, "bot_id")}
		if c.Kind == ChangeComment && m.ThreadTS == "" {
			m.ThreadTS = c.ID
		}
		if m.User == "" && m.BotID == "" {
			m.User = SlackUserID
		}
		m.TS = c.ID
		if c.Kind == ChangeComment || m.TS == "" {
			m.TS = s.uniqueTS(ch.ID, c.At)
		}
		if m.ThreadTS != "" {
			if parent := s.message(ch.ID, m.ThreadTS); parent != nil {
				parent.ReplyCount++
			}
		}
		if only, _ := c.Data["socket_only"].(bool); only {
			if s.socketOnly[ch.ID] == nil {
				s.socketOnly[ch.ID] = map[string]bool{}
			}
			s.socketOnly[ch.ID][m.TS] = true
		} else {
			s.messages[ch.ID] = append(s.messages[ch.ID], m)
			slices.SortStableFunc(s.messages[ch.ID], func(a, b SlackMessage) int { return cmpTS(a.TS, b.TS) })
		}
		for k, v := range map[string]string{"user": m.User, "bot_id": m.BotID, "subtype": m.Subtype, "thread_ts": m.ThreadTS} {
			if v != "" {
				event[k] = v
			}
		}
		event["text"], event["ts"], event["event_ts"] = m.Text, m.TS, m.TS
	case ChangeUpdate:
		m := s.message(ch.ID, c.ID)
		if m == nil {
			return nil, "", false
		}
		prev := *m
		m.Text = dataString(c.Data, "text")
		m.Edited = &SlackEdited{User: m.User, TS: s.uniqueTS(ch.ID, c.At)}
		event["subtype"], event["message"], event["previous_message"] = "message_changed", *m, prev
		event["ts"], event["event_ts"] = m.Edited.TS, m.Edited.TS
	case ChangeDelete:
		i := slices.IndexFunc(s.messages[ch.ID], func(m SlackMessage) bool { return m.TS == c.ID })
		if i < 0 {
			return nil, "", false
		}
		prev := s.messages[ch.ID][i]
		s.messages[ch.ID] = slices.Delete(s.messages[ch.ID], i, i+1)
		ts := s.uniqueTS(ch.ID, c.At)
		event["subtype"], event["deleted_ts"], event["previous_message"] = "message_deleted", c.ID, prev
		event["ts"], event["event_ts"] = ts, ts
	case ChangeReact:
		m := s.message(ch.ID, c.ID)
		user, name := dataString(c.Data, "user"), dataString(c.Data, "emoji")
		if m == nil {
			return nil, "", false
		}
		if user == "" {
			user = SlackUserID
		}
		remove, _ := c.Data["remove"].(bool)
		i := slices.IndexFunc(m.Reactions, func(r SlackReaction) bool { return r.Name == name && slices.Contains(r.Users, user) })
		if remove != (i >= 0) {
			return nil, "", false // already_reacted, or no_reaction
		}
		typ := "reaction_added"
		if remove {
			typ = "reaction_removed"
			r := &m.Reactions[i]
			r.Users, r.Count = slices.DeleteFunc(slices.Clone(r.Users), func(u string) bool { return u == user }), r.Count-1
			if r.Count == 0 {
				m.Reactions = slices.Delete(m.Reactions, i, i+1)
			}
		} else if j := slices.IndexFunc(m.Reactions, func(r SlackReaction) bool { return r.Name == name }); j >= 0 {
			m.Reactions[j].Users, m.Reactions[j].Count = append(slices.Clone(m.Reactions[j].Users), user), m.Reactions[j].Count+1
		} else {
			m.Reactions = append(m.Reactions, SlackReaction{Name: name, Users: []string{user}, Count: 1})
		}
		event = map[string]any{"type": typ, "user": user, "reaction": name, "item_user": m.User,
			"item": map[string]any{"type": "message", "channel": ch.ID, "ts": m.TS}, "event_ts": s.uniqueTS(ch.ID, c.At)}
	default:
		return nil, "", false
	}
	// Slack pushes only what the app can see, once, naming one installation that sees it.
	if seen := s.visibleTo(ch); len(seen) > 0 {
		return event, seen[0], true
	}
	return event, "", false
}

// uniqueTS is the ts of a change at t, unique within the channel.
func (s *Slack) uniqueTS(channel string, t time.Time) string {
	sec, us := t.Unix(), int64(t.Nanosecond()/1000)
	for {
		ts := fmt.Sprintf("%d.%06d", sec, us)
		if s.message(channel, ts) == nil && !s.socketOnly[channel][ts] {
			return ts
		}
		us++
		if us == 1_000_000 {
			sec, us = sec+1, 0
		}
	}
}

// --- socket mode ---

func (s *Slack) appsConnectionsOpen(w http.ResponseWriter, r *http.Request, g Grant) {
	if r.Method != http.MethodPost {
		slackErr(w, "method_not_supported_for_channel_type")
		return
	}
	if !strings.HasPrefix(bearer(r), "xapp-") {
		slackErr(w, "not_allowed_token_type")
		return
	}
	if !needSlackScope(w, g, "connections:write") {
		return
	}
	ticket := randomHex(16)
	s.tickets[ticket] = g.Account
	u := "wss://" + HostSlackSocket + "/link/?ticket=" + ticket + "&app_id=" + g.Account
	if s.socketURL != "" {
		u = strings.ReplaceAll(s.socketURL, "{ticket}", ticket)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "url": u})
}

// SetSocketURL makes apps.connections.open return url instead of the fake socket host's URL, with "{ticket}"
// replaced by a fresh ticket the socket host accepts; "" restores the default. It is for the broker's check that a
// returned URL lies inside the stream slot's fence before it dials (a hostile or misconfigured answer:
// wss://evil.example/link/?ticket={ticket}, ws://wss-primary.slack.com/link/?ticket={ticket}, another path).
func (s *Slack) SetSocketURL(url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.socketURL = url
}

// socketHandler serves HostSlackSocket: GET /link/?ticket=… upgrades to the socket-mode WebSocket.
func (s *Slack) socketHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/link/" {
			http.NotFound(w, r)
			return
		}
		ticket := r.URL.Query().Get("ticket")
		s.mu.Lock()
		app, ok := s.tickets[ticket]
		delete(s.tickets, ticket)
		s.mu.Unlock()
		if !ok {
			http.Error(w, "invalid ticket", http.StatusUnauthorized)
			return
		}
		conn, rw, ok := upgradeWS(w, r)
		if !ok {
			return
		}
		// The hello is written before the socket is registered, as Slack greets before any envelope: a change applied
		// meanwhile must not reach this socket ahead of its hello (the client would rightly drop the session).
		s.mu.Lock()
		s.nextSock++
		sk := &slackSocket{conn: conn, app: app, seq: s.nextSock}
		err := sk.send(map[string]any{"type": "hello", "num_connections": len(s.sockets) + 1,
			"connection_info": map[string]any{"app_id": app}})
		if err == nil {
			s.sockets[conn] = sk
		}
		s.mu.Unlock()
		if err != nil {
			_ = conn.Close()
			return
		}
		go s.readAcks(conn, rw.Reader)
	})
}

// upgradeWS answers a WebSocket upgrade (RFC 6455, HTTP/1.1 only) and hijacks the connection.
func upgradeWS(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.ReadWriter, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return nil, nil, false
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket needs HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return nil, nil, false
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, false
	}
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // G401: RFC 6455
	_, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, false
	}
	return conn, rw, true
}

// maxClientFrame bounds a client frame; an ack is a few dozen bytes.
const maxClientFrame = 64 << 10

// readAcks reads the client's frames until it goes away and records each acknowledged envelope id.
func (s *Slack) readAcks(conn net.Conn, r *bufio.Reader) {
	defer s.closeSlackSocket(conn)
	for {
		op, payload, err := readWSFrame(r)
		if err != nil || op == 0x8 {
			return
		}
		if op == 0x9 { // a ping: pong with its payload, as Slack's socket host does
			s.mu.Lock()
			sk := s.sockets[conn]
			s.mu.Unlock()
			if sk == nil {
				return
			}
			sk.mu.Lock()
			err := writeWSFrame(conn, 0xA, payload)
			sk.mu.Unlock()
			if err != nil {
				return
			}
			continue
		}
		if op != 0x1 {
			continue
		}
		var ack struct {
			EnvelopeID string `json:"envelope_id"`
		}
		if json.Unmarshal(payload, &ack) == nil && ack.EnvelopeID != "" {
			s.mu.Lock()
			s.acks = append(s.acks, ack.EnvelopeID)
			s.mu.Unlock()
		}
	}
}

var errWSFrame = errors.New("fakes: bad websocket frame")

// readWSFrame reads one client frame (masked, unfragmented) and returns its opcode and unmasked payload.
func readWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	if h[0]&0x80 == 0 || h[1]&0x80 == 0 { // fragmented, or unmasked from a client
		return 0, nil, errWSFrame
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > maxClientFrame {
		return 0, nil, errWSFrame
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return h[0] & 0x0f, p, nil
}

func (s *Slack) closeSlackSocket(c net.Conn) {
	s.mu.Lock()
	delete(s.sockets, c)
	s.mu.Unlock()
	_ = c.Close()
}

// SocketAcks returns the envelope ids the socket-mode clients acknowledged, in order.
func (s *Slack) SocketAcks() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.acks)
}

// Sockets returns the number of open socket-mode connections.
func (s *Slack) Sockets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sockets)
}

// Disconnect sends Slack's disconnect message (reason: refresh_requested, warning, link_disabled) to every
// socket-mode connection and closes it, as Slack does before it rotates a connection.
func (s *Slack) Disconnect(reason string) {
	for _, sk := range s.openSockets() {
		_ = sk.send(map[string]any{"type": "disconnect", "reason": reason,
			"debug_info": map[string]any{"host": HostSlackSocket}})
		s.closeSlackSocket(sk.conn)
	}
}

// DropSlackSockets closes every socket-mode connection without a disconnect message.
func (s *Slack) DropSlackSockets() {
	for _, sk := range s.openSockets() {
		s.closeSlackSocket(sk.conn)
	}
}

func (s *Slack) openSockets() []*slackSocket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*slackSocket, 0, len(s.sockets))
	for _, sk := range s.sockets {
		out = append(out, sk)
	}
	return out
}

// SlackTS renders t as a Slack ts (Unix seconds and microseconds), as scripted messages get it.
func SlackTS(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10) + fmt.Sprintf(".%06d", t.Nanosecond()/1000)
}
