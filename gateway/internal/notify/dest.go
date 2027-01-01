package notify

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/netguard"
)

// Destination kinds.
const (
	ChannelTelegram = "telegram"
	ChannelNtfy     = "ntfy"
	ChannelWebhook  = "webhook"
)

// Destination is where a user's notifications go. It is sealed as a whole (ADR-0054 §2): every field may be a
// secret (the bot token; the topic, which on a public ntfy server is the only access control; the webhook secret)
// or tell where the user lives (the chat id, the URLs).
type Destination struct {
	Kind     string    `json:"kind"`
	Telegram *Telegram `json:"telegram,omitempty"`
	Ntfy     *Ntfy     `json:"ntfy,omitempty"`
	Webhook  *Webhook  `json:"webhook,omitempty"`
}

// Telegram is the user's own bot and the chat it writes to (the user's chat with the bot, a group or a channel).
type Telegram struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

// Ntfy is a topic on an ntfy server.
type Ntfy struct {
	Server string `json:"server"`          // https://ntfy.sh, or a self-hosted server (its normalised https URL)
	Topic  string `json:"topic"`           // [A-Za-z0-9_-]{1,64}
	Token  string `json:"token,omitempty"` // an access token for a protected topic
}

// Webhook is a Standard Webhooks endpoint and its signing secret (whsec_…, made by kelso).
type Webhook struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

var (
	botTokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,80}$`)
	chatIDRe   = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31})$`)
	topicRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ntfyTokRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	secretRe   = regexp.MustCompile(`^whsec_[A-Za-z0-9+/]{32,88}={0,2}$`)
)

// DefaultNtfyServer is the ntfy server a destination without one uses.
const DefaultNtfyServer = "https://ntfy.sh"

// checkHTTPS accepts only netguard's strict https form of a URL, without a query or a fragment (either could carry
// a secret into logs), and returns it normalised. A bare origin gets the path "/". With trim, a trailing "/" is
// removed from the result (an ntfy server, to which "/topic" is added).
func checkHTTPS(field, raw string, trim bool) (string, error) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, "https://"); ok && !strings.ContainsAny(rest, "/?#") {
		s += "/"
	}
	t, err := netguard.ParseURL(s)
	if err != nil || t.RawQuery != "" {
		return "", fmt.Errorf("%s must be an https URL without a query", field)
	}
	out := t.String()
	if trim {
		out = strings.TrimSuffix(out, "/")
	}
	return out, nil
}

// Normalize checks d and returns it in its stored form. A webhook without a secret gets a new one.
func (d Destination) Normalize() (Destination, error) {
	out := Destination{Kind: d.Kind}
	n := 0
	for _, set := range []bool{d.Telegram != nil, d.Ntfy != nil, d.Webhook != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return Destination{}, fmt.Errorf("exactly one of telegram, ntfy and webhook must be set")
	}
	switch {
	case d.Kind == ChannelTelegram && d.Telegram != nil:
		t := *d.Telegram
		t.BotToken, t.ChatID = strings.TrimSpace(t.BotToken), strings.TrimSpace(t.ChatID)
		if !botTokenRe.MatchString(t.BotToken) {
			return Destination{}, fmt.Errorf("telegram.bot_token is not a bot token (123456:ABC…, from @BotFather)")
		}
		if !chatIDRe.MatchString(t.ChatID) {
			return Destination{}, fmt.Errorf("telegram.chat_id must be a numeric chat id or @channelname")
		}
		out.Telegram = &t
	case d.Kind == ChannelNtfy && d.Ntfy != nil:
		t := *d.Ntfy
		if t.Server == "" {
			t.Server = DefaultNtfyServer
		}
		s, err := checkHTTPS("ntfy.server", t.Server, true)
		if err != nil {
			return Destination{}, err
		}
		t.Server = s
		if !topicRe.MatchString(t.Topic) {
			return Destination{}, fmt.Errorf("ntfy.topic must be 1 to 64 letters, digits, '_' or '-'")
		}
		if t.Token != "" && !ntfyTokRe.MatchString(t.Token) {
			return Destination{}, fmt.Errorf("ntfy.token is not an access token")
		}
		out.Ntfy = &t
	case d.Kind == ChannelWebhook && d.Webhook != nil:
		t := *d.Webhook
		u, err := checkHTTPS("webhook.url", t.URL, false)
		if err != nil {
			return Destination{}, err
		}
		t.URL = u
		if t.Secret == "" {
			if t.Secret, err = NewWebhookSecret(); err != nil {
				return Destination{}, err
			}
		} else if !secretRe.MatchString(t.Secret) {
			return Destination{}, fmt.Errorf("webhook.secret must be a whsec_ secret")
		}
		out.Webhook = &t
	default:
		return Destination{}, fmt.Errorf("kind must be telegram, ntfy or webhook, matching the destination given")
	}
	return out, nil
}

// NewWebhookSecret returns a Standard Webhooks secret: whsec_ and 32 random bytes in base64.
func NewWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(b), nil
}

// Hint is what the API shows of a destination (ADR-0054 §2): enough to recognise it, nothing to reuse it.
func (d Destination) Hint() string {
	switch {
	case d.Telegram != nil:
		return "Telegram chat " + tail(d.Telegram.ChatID, 4)
	case d.Ntfy != nil:
		host := strings.TrimPrefix(d.Ntfy.Server, "https://")
		// On a public server the topic is the only access control: its end is shown only when it is long enough
		// that the end gives little of it away.
		topic := "…"
		if len(d.Ntfy.Topic) >= minTopicShown {
			topic = tail(d.Ntfy.Topic, 3)
		}
		return "ntfy " + host + "/" + topic
	case d.Webhook != nil:
		t, err := netguard.ParseURL(d.Webhook.URL)
		if err != nil {
			return "webhook"
		}
		return "webhook " + t.Host
	}
	return ""
}

// minTopicShown is the shortest ntfy topic whose last 3 characters a hint shows.
const minTopicShown = 12

// tail shows the last n characters of s behind an ellipsis.
func tail(s string, n int) string {
	if len(s) <= n {
		return "…" + s
	}
	return "…" + s[len(s)-n:]
}

// MaxLines bounds the per-request lines of a names-level notification; more are summed up as "and N more".
const MaxLines = 5

// maxName bounds a requester's name in characters.
const maxName = 40

// CleanName makes a registered app or agent name safe for a notification: letters, digits, spaces, '_' and '-'
// only (no '.', ':', '/' or '@', so a name never looks like a link, a domain or an address a messenger would turn
// into one), runs of anything else become one '-', and at most 40 characters. An empty result is "".
func CleanName(s string) string {
	var b strings.Builder
	dash := false
	n := 0
	for _, r := range s {
		if n >= maxName {
			break
		}
		ok := unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '_' || r == '-'
		if !ok || r == utf8.RuneError {
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				n++
			}
			dash = true
			continue
		}
		dash = false
		b.WriteRune(r)
		n++
	}
	return strings.Trim(strings.Join(strings.Fields(b.String()), " "), "- ")
}

// cleanWord keeps a category or service code from kelso's own vocabulary: lower-case letters, digits, '_' and '-',
// at most 32 characters; anything else is dropped.
func cleanWord(s string) string {
	if len(s) == 0 || len(s) > 32 {
		return ""
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return ""
		}
	}
	return s
}

// Title is the one-line headline of n.
func (n Notification) Title() string {
	switch n.Kind {
	case KindTest:
		return "kelso: test notification"
	case KindResolved:
		return "kelso: no request waits for you now"
	case KindReminder:
		return "kelso: still waiting: " + requests(n.Count, n.More)
	case KindKeepFailing:
		return "kelso: can't renew a kept item; still trying"
	case KindKeepReleased:
		return "kelso: stopped keeping an item"
	case KindKeepEnded:
		if n.Keep != nil && n.Keep.Gone {
			return "kelso: a kept item it may no longer renew is no longer scheduled"
		}
		return "kelso: deleted a kept item it may no longer renew"
	case KindKeepLeft:
		return "kelso: could not delete the drafts of a removed connection"
	case KindEnding:
		switch {
		case n.OfWorkspace == 1 && n.Count == 1:
			return "kelso: 1 agent of the workspace stops working soon"
		case n.OfWorkspace == n.Count && n.Count > 0:
			return fmt.Sprintf("kelso: %d agents of the workspace stop working soon", n.Count)
		case n.OfWorkspace > 0:
			return fmt.Sprintf("kelso: %d agents, apps or devices stop working soon, %d of them the workspace's", n.Count, n.OfWorkspace)
		case n.Count == 1:
			return "kelso: 1 of your agents, apps or devices stops working soon"
		}
		return fmt.Sprintf("kelso: %d of your agents, apps or devices stop working soon", n.Count)
	}
	if n.Count == 1 && !n.More {
		return "kelso: 1 request waits for you"
	}
	return "kelso: " + requests(n.Count, n.More) + " wait for you"
}

// longTime says a time of a day or more.
func longTime(d time.Duration) string {
	switch {
	case d == 24*time.Hour:
		return "1 day"
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return fmt.Sprintf("%d hours", d/time.Hour)
}

func requests(n int, more bool) string {
	plus := ""
	if more {
		plus = "+"
	}
	if n == 1 && !more {
		return "1 request"
	}
	return fmt.Sprintf("%d%s requests", n, plus)
}

// Body is the text under the title: the names-level lines, then the link. Plain text only: no markup, and nothing
// in it came from a service.
func (n Notification) Body() string {
	var b strings.Builder
	switch n.Kind {
	case KindTest:
		b.WriteString("Approvals that wait for you will be announced here. Approving always happens on the approval page, with your passkey.\n")
	case KindResolved:
		b.WriteString("The requests were decided, cancelled or expired.\n")
	case KindEnding:
		if n.Ends != nil {
			first := "It stops"
			if n.Count > 1 {
				first = "The first stops"
			}
			fmt.Fprintf(&b, "%s on %s. Open kelso to see which, and to keep what you still need.\n", first, endTime(*n.Ends))
			if n.IdleLimit > 0 {
				fmt.Fprintf(&b, "Your workspace ends an access after %s without use.\n", longTime(n.IdleLimit))
			}
		}
	case KindKeepFailing:
		if k := n.Keep; k != nil {
			at := ""
			if !k.ActsAt.IsZero() {
				at = " at " + k.ActsAt.UTC().Format(time.RFC3339)
			}
			if k.Withdrawn {
				fmt.Fprintf(&b, "Connection %s may no longer be used for %s, so kelso tries to delete it at the service. That has failed "+
					"%d times since %s (last: %s). kelso keeps trying; if it can't, the service ends the item by itself%s (a Slack draft "+
					"posts). Delete it there.\n", k.Connection, keptName(k.Item), k.Attempts, k.Since.UTC().Format(time.RFC3339), k.Code, at)
				break
			}
			fmt.Fprintf(&b, "%s of %s on connection %s has failed %d times since %s (last: %s). kelso keeps trying; "+
				"if it can't, the service ends the item by itself%s (a Slack draft posts). Check the connection, or delete the item.\n",
				k.Op, k.Item, k.Connection, k.Attempts, k.Since.UTC().Format(time.RFC3339), k.Code, at)
		}
	case KindKeepEnded:
		if k := n.Keep; k != nil && k.Gone {
			fmt.Fprintf(&b, "Connection %s may no longer be used for %s, so kelso stopped renewing it. It is no longer scheduled at the "+
				"service, but deletion was not confirmed for every recorded part. It is not known whether it was posted; "+
				"an unconfirmed part may instead have been deleted earlier or never created.\n", k.Connection, keptName(k.Item))
		} else if k != nil {
			fmt.Fprintf(&b, "Connection %s may no longer be used for %s, so kelso deleted it at the service instead of renewing it. "+
				"Nothing was posted.\n", k.Connection, keptName(k.Item))
		}
	case KindKeepReleased:
		if k := n.Keep; k != nil {
			fmt.Fprintf(&b, "%s of %s on connection %s found it changed in the service so that it is no longer kelso's "+
				"to keep (a Slack draft rescheduled to post sooner): kelso no longer keeps it, and it ends by itself at "+
				"its own time (the draft posts then) unless you delete it.\n", k.Op, k.Item, k.Connection)
		}
	case KindKeepLeft:
		if k := n.Keep; k != nil {
			fmt.Fprintf(&b, "Connection %s has ended, and kelso could not delete %d of its drafts. The service posts each "+
				"by itself at its time, unless you delete it there:\n", k.Connection, len(k.Left))
			for i, l := range k.Left {
				if i == maxLeftLines {
					fmt.Fprintf(&b, "• and %d more\n", len(k.Left)-i)
					break
				}
				b.WriteString(leftLine(l))
			}
		}
	}
	for _, l := range n.Lines {
		b.WriteString("• ")
		b.WriteString(l.String())
		b.WriteByte('\n')
	}
	if n.Others > 0 {
		fmt.Fprintf(&b, "• and %d more\n", n.Others)
	}
	if n.Link != "" && n.Kind != KindResolved {
		b.WriteString(n.Link)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// keptName names a kept item by its id at the service; a tentative one has none yet.
func keptName(item string) string {
	if item == "" {
		return "a draft whose id kelso never learned"
	}
	return item
}

// maxLeftLines bounds the drafts one notification names; the audit log and the gateway's log name the rest.
const maxLeftLines = 10

// leftLine renders a draft that is left, by its ids: "• Q123 in C456, posts at 2026-01-02T15:04:05Z (broker_offline)".
func leftLine(l core.KeptLeft) string {
	id, at := l.Item, "at a time kelso doesn't know"
	if id == "" {
		id = "a draft whose id kelso never learned"
	}
	if l.Channel != "" {
		id += " in " + l.Channel
	}
	if !l.ActsAt.IsZero() {
		at = "at " + l.ActsAt.UTC().Format(time.RFC3339)
	}
	verb := "posts"
	if l.Code == core.KeptActed {
		verb = "was due to post"
	}
	return fmt.Sprintf("• %s, %s %s (%s)\n", id, verb, at, l.Code)
}

// Text is the title and the body, for channels with one text field.
func (n Notification) Text() string {
	if body := n.Body(); body != "" {
		return n.Title() + "\n" + body
	}
	return n.Title()
}

func endTime(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }

// String renders a line: "name: write, outward (github)", or "name: 5 January 2027, 10:00 UTC" for an end.
func (l Line) String() string {
	who := l.Who
	if who == "" {
		who = "an agent"
	}
	s := who
	if l.Ends != nil {
		return s + ": " + endTime(*l.Ends)
	}
	if len(l.Categories) > 0 {
		s += ": " + strings.Join(l.Categories, ", ")
	}
	if l.Service != "" {
		s += " (" + l.Service + ")"
	}
	return s
}
