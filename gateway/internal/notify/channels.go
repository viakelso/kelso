package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/netguard"
)

// DefaultTelegramAPI is the Telegram Bot API origin.
const DefaultTelegramAPI = "https://api.telegram.org"

// SendTimeout bounds one delivery (15 Interfaces: Notifier, 10 s).
const SendTimeout = 10 * time.Second

// maxResponse bounds what is read of a response.
const maxResponse = 16 << 10

// Channels is the open Notifier: it delivers to the destination in the Notification (Telegram, ntfy, webhook).
type Channels struct {
	// Client sends the requests. Nil: GuardedClient(nil).
	Client *http.Client
	// TelegramAPI is the Bot API origin (tests point it at a fake). Empty: DefaultTelegramAPI.
	TelegramAPI string
}

var _ Notifier = (*Channels)(nil)

// GuardedClient is the default client (ADR-0054 §6): netguard's dialer (public addresses only, except the hosts in
// allowPrivate; resolver pinning; no proxy), no redirects, SendTimeout.
func GuardedClient(allowPrivate []string) *http.Client {
	d := &netguard.Dialer{AllowPrivate: allowPrivate}
	return &http.Client{Transport: netguard.NewTransport(d), CheckRedirect: netguard.RedirectPolicy(nil), Timeout: SendTimeout}
}

// Channels implements Notifier.
func (c *Channels) Channels() []string { return []string{ChannelTelegram, ChannelNtfy, ChannelWebhook} }

// Notify implements Notifier.
func (c *Channels) Notify(ctx context.Context, n Notification) (DeliveryID, error) {
	d := n.Dest
	switch {
	case d.Telegram != nil:
		return c.telegramSend(ctx, d.Telegram, n)
	case d.Ntfy != nil:
		return c.ntfySend(ctx, d.Ntfy, n)
	case d.Webhook != nil:
		return c.webhookSend(ctx, d.Webhook, n, "")
	}
	return "", &Error{Code: CodeInvalid}
}

// Retract implements Notifier: Telegram edits the announcing message; ntfy and webhooks get a short message.
func (c *Channels) Retract(ctx context.Context, id DeliveryID, n Notification) error {
	d := n.Dest
	switch {
	case d.Telegram != nil:
		if msg, err := strconv.ParseInt(string(id), 10, 64); err == nil && msg > 0 {
			return c.telegramEdit(ctx, d.Telegram, msg, n)
		}
		_, err := c.telegramSend(ctx, d.Telegram, n)
		return err
	case d.Ntfy != nil:
		_, err := c.ntfySend(ctx, d.Ntfy, n)
		return err
	case d.Webhook != nil:
		_, err := c.webhookSend(ctx, d.Webhook, n, id)
		return err
	}
	return &Error{Code: CodeInvalid}
}

func (c *Channels) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return GuardedClient(nil)
}

// do sends req and returns the body of a 2xx response; any failure is an *Error whose code names what happened and
// whose cause names no URL (a Telegram URL carries the bot token in its path).
func (c *Channels) do(req *http.Request) ([]byte, error) {
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if code := statusCode(resp.StatusCode); code != "" {
		return nil, &Error{Code: code, err: fmt.Errorf("status %d", resp.StatusCode)}
	}
	return body, nil
}

func statusCode(s int) string {
	switch {
	case s >= 200 && s < 300:
		return ""
	case s == http.StatusUnauthorized || s == http.StatusForbidden:
		return CodeUnauthorized
	case s == http.StatusNotFound:
		return CodeNotFound
	case s == http.StatusTooManyRequests:
		return CodeRateLimited
	case s >= 500:
		return CodeUnavailable
	}
	return CodeRejected
}

func transportError(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		return &Error{Code: CodeBlocked, err: netguard.ErrBlocked}
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return &Error{Code: CodeTimeout, err: context.DeadlineExceeded}
	}
	// The cause is dropped: a *url.Error carries the URL, and with it a bot token.
	return &Error{Code: CodeUnreachable, err: errors.New("the request failed")}
}

func newRequest(ctx context.Context, url string, body []byte, contentType string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, &Error{Code: CodeInvalid, err: errors.New("bad request URL")}
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "kelso-gateway")
	return req, nil
}

// --- Telegram (Bot API sendMessage / editMessageText, plain text: no parse_mode, no link previews) ---

func (c *Channels) telegramURL(t *Telegram, method string) string {
	base := c.TelegramAPI
	if base == "" {
		base = DefaultTelegramAPI
	}
	return strings.TrimSuffix(base, "/") + "/bot" + t.BotToken + "/" + method
}

type telegramResult struct {
	OK     bool `json:"ok"`
	Result struct {
		MessageID int64 `json:"message_id"`
	} `json:"result"`
}

func telegramChat(id string) any {
	if n, err := strconv.ParseInt(id, 10, 64); err == nil {
		return n
	}
	return id
}

func (c *Channels) telegramSend(ctx context.Context, t *Telegram, n Notification) (DeliveryID, error) {
	body, err := json.Marshal(map[string]any{"chat_id": telegramChat(t.ChatID), "text": n.Text(),
		"link_preview_options": map[string]any{"is_disabled": true}})
	if err != nil {
		return "", err
	}
	req, err := newRequest(ctx, c.telegramURL(t, "sendMessage"), body, "application/json")
	if err != nil {
		return "", err
	}
	out, err := c.do(req)
	if err != nil {
		return "", err
	}
	var r telegramResult
	if json.Unmarshal(out, &r) != nil || !r.OK {
		return "", &Error{Code: CodeRejected, err: errors.New("telegram: not ok")}
	}
	return DeliveryID(strconv.FormatInt(r.Result.MessageID, 10)), nil
}

func (c *Channels) telegramEdit(ctx context.Context, t *Telegram, msg int64, n Notification) error {
	body, err := json.Marshal(map[string]any{"chat_id": telegramChat(t.ChatID), "message_id": msg, "text": n.Text(),
		"link_preview_options": map[string]any{"is_disabled": true}})
	if err != nil {
		return err
	}
	req, err := newRequest(ctx, c.telegramURL(t, "editMessageText"), body, "application/json")
	if err != nil {
		return err
	}
	_, err = c.do(req)
	return err
}

// --- ntfy (publish as a POST of the message body with headers) ---

func (c *Channels) ntfySend(ctx context.Context, t *Ntfy, n Notification) (DeliveryID, error) {
	req, err := newRequest(ctx, t.Server+"/"+t.Topic, []byte(n.Body()), "text/plain; charset=utf-8")
	if err != nil {
		return "", err
	}
	req.Header.Set("Title", n.Title())
	req.Header.Set("Markdown", "no")
	if n.Link != "" && n.Kind != KindResolved {
		req.Header.Set("Click", n.Link)
	}
	switch n.Kind {
	case KindResolved:
		req.Header.Set("Priority", "2")
		req.Header.Set("Tags", "white_check_mark")
	case KindTest:
		req.Header.Set("Tags", "test_tube")
	case KindEnding:
		req.Header.Set("Tags", "hourglass_flowing_sand") // there are days left, so the default priority
	default:
		req.Header.Set("Priority", "4")
		req.Header.Set("Tags", "bell")
	}
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	out, err := c.do(req)
	if err != nil {
		return "", err
	}
	var r struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(out, &r)
	if cleanWord(strings.ToLower(r.ID)) == "" {
		r.ID = ""
	}
	return DeliveryID(r.ID), nil
}

// --- Standard Webhooks (https://www.standardwebhooks.com/) ---

// WebhookPayload is the JSON body of a notification webhook: the Standard Webhooks envelope (type, timestamp,
// data) around the same fields the message has.
type WebhookPayload struct {
	Type      string      `json:"type"` // kelso.approvals.pending | .reminder | .resolved | .test, kelso.accesses.ending
	Timestamp time.Time   `json:"timestamp"`
	Data      WebhookData `json:"data"`
}

// WebhookData is the notification as data.
type WebhookData struct {
	Count    int    `json:"count"`
	More     bool   `json:"more,omitempty"`
	URL      string `json:"url,omitempty"`
	Text     string `json:"text"`
	Items    []Line `json:"items,omitempty"`
	Others   int    `json:"others,omitempty"`   // waiting requests beyond items
	Replaces string `json:"replaces,omitempty"` // the webhook-id of the notification a resolved one follows up
	// EndsAt is when the first of the accesses ends (kelso.accesses.ending); count says how many end soon.
	EndsAt *time.Time `json:"ends_at,omitempty"`
}

// SignWebhook returns the webhook-signature header value for msgID, ts and body under secret (whsec_…): "v1," and
// the base64 HMAC-SHA256 of "msgID.ts.body" keyed by the secret's decoded bytes.
func SignWebhook(secret, msgID string, ts int64, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return "", &Error{Code: CodeInvalid, err: errors.New("webhook secret does not decode")}
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msgID + "." + strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil)), nil
}

func (c *Channels) webhookSend(ctx context.Context, w *Webhook, n Notification, replaces DeliveryID) (DeliveryID, error) {
	id := n.ID
	if id == "" {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		id = "msg_" + hex.EncodeToString(rnd[:])
	}
	ts := n.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	typ := "kelso.approvals." + string(n.Kind)
	switch n.Kind {
	case KindKeepFailing:
		typ = "kelso.keeper.failing"
	case KindKeepReleased:
		typ = "kelso.keeper.released"
	case KindKeepEnded:
		typ = "kelso.keeper.ended"
	case KindKeepLeft:
		typ = "kelso.keeper.left"
	case KindEnding:
		typ = "kelso.accesses.ending"
	}
	p := WebhookPayload{Type: typ, Timestamp: ts.UTC(),
		Data: WebhookData{Count: n.Count, More: n.More, Text: n.Text(), Items: n.Lines, Others: n.Others, Replaces: string(replaces),
			EndsAt: n.Ends}}
	if n.Kind != KindResolved {
		p.Data.URL = n.Link
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sig, err := SignWebhook(w.Secret, id, ts.Unix(), body)
	if err != nil {
		return "", err
	}
	req, err := newRequest(ctx, w.URL, body, "application/json")
	if err != nil {
		return "", err
	}
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set("webhook-signature", sig)
	if _, err := c.do(req); err != nil {
		return "", err
	}
	return DeliveryID(id), nil
}
