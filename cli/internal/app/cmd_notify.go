package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Approval notifications (ADR-0054): where kelso tells you that approvals wait (your own Telegram bot, an ntfy
// topic or a signed webhook) and how much it says. Like signed-in devices, they are account settings: the gateway
// answers a web session or the top level (`kelso login --admin`). Changing them takes a passkey step-up; turning
// them off and the test do not. A notification never lets anyone approve: approving stays on the approval page.

var notifyColumns = []output.Column{
	{Header: "CHANNEL", Path: "kind"}, {Header: "DESTINATION", Path: "hint"}, {Header: "ON", Path: "enabled"},
	{Header: "DETAIL", Path: "detail"}, {Header: "REMINDER", Path: "reminder"}, {Header: "FOLLOW-UP", Path: "follow_up"},
	{Header: "LAST SENT", Path: "last_sent_at"}, {Header: "LAST TEST", Path: "last_test_at"},
	{Header: "LAST OK", Path: "last_ok_at"}, {Header: "LAST ERROR", Path: "last_error"}, {Header: "FAILING", Path: "failing"},
}

var notifyChannels = []string{"telegram", "ntfy", "webhook"}

func init() {
	register(&command{
		name:     "notify show",
		summary:  "Show where kelso tells you that approvals wait (needs kelso login --admin)",
		examples: []string{"kelso notify show", "kelso notify show --json"},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			r, err := s.admin().GetNotificationSettingsWithResponse(ctx)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			if !r.JSON200.Configured {
				inv.note("No notifications are set. Set them with `kelso notify set telegram --chat-id <id>` (the bot token is read without echo).")
			}
			return inv.print(r.JSON200, notifyColumns)
		},
	})
	register(&command{
		name: "notify set",
		summary: "Set where and how kelso tells you that approvals wait (passkey step-up); a Telegram bot token, an " +
			"ntfy topic and its access token, and a webhook URL are secrets: read from the terminal without echo, or " +
			"from standard input (an ntfy topic on the first line, its token on the next), never from a flag",
		examples: []string{
			"kelso notify set telegram --chat-id 123456789",
			"kelso notify set ntfy --server https://ntfy.sh",
			"printf '%s\n' \"$TOPIC\" | kelso notify set ntfy",
			"printf '%s\n' \"$WEBHOOK_URL\" | kelso notify set webhook",
			"kelso notify set --detail names --reminder 30m --follow-up",
			"kelso notify set --no-enabled",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "channel"}}, Flags: []argv.Flag{
			{Name: "chat-id", Kind: argv.String, Help: "telegram: the chat your bot writes to (a numeric id, or @channelname)"},
			{Name: "server", Kind: argv.String, Help: "ntfy: the server (default https://ntfy.sh)"},
			{Name: "with-token", Kind: argv.Bool, Help: "ntfy: also read an access token for a protected topic"},
			{Name: "detail", Kind: argv.String, Values: []string{"minimal", "names"}, Help: "minimal: the count and a " +
				"link (default); names: also who asked and the action categories. Never the request's content"},
			{Name: "reminder", Kind: argv.String, Help: "send one reminder after this long if the requests still wait, 5m to 24h; 0s turns it off"},
			{Name: "follow-up", Kind: argv.Bool, Help: "say so when nothing waits any more (Telegram edits the last message in place, without a new alert)"},
			{Name: "enabled", Kind: argv.Bool, Help: "turn notifications on or (--no-enabled) off, keeping the destination"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runNotifySet,
	})
	register(&command{
		name:     "notify off",
		summary:  "Turn approval notifications off and forget the destination",
		examples: []string{"kelso notify off", "kelso notify off --json"},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			r, err := s.admin().DeleteNotificationSettingsWithResponse(ctx)
			if err := check(r, err, http.StatusNoContent); err != nil {
				return err
			}
			inv.note("Notifications are off; the destination is deleted.")
			return inv.print(map[string]any{"configured": false}, nil)
		},
	})
	register(&command{
		name:     "notify test",
		summary:  "Send a test notification to your destination now; one that gets through clears a failing destination",
		examples: []string{"kelso notify test", "kelso notify test --json"},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			r, err := s.admin().TestNotificationWithResponse(ctx)
			if err := check(r, err, http.StatusNoContent); err != nil {
				return err
			}
			inv.note("Sent. If nothing arrives, check `kelso notify show` for the last error.")
			return inv.print(map[string]any{"sent": true}, nil)
		},
	})
}

func runNotifySet(ctx context.Context, inv *invocation) error {
	dest := map[string]any{}
	channel := inv.str("channel")
	destFlags := map[string]string{"chat_id": "telegram", "server": "ntfy"}
	for f, ch := range destFlags {
		if inv.str(f) != "" && ch != channel {
			return clierr.Usage("--" + strings.ReplaceAll(f, "_", "-") + " belongs to `kelso notify set " + ch + "`")
		}
	}
	if inv.flag("with_token") && channel != "ntfy" {
		return clierr.Usage("--with-token belongs to `kelso notify set ntfy`")
	}
	switch channel {
	case "":
	case "telegram":
		chat := inv.str("chat_id")
		if chat == "" {
			return clierr.Usage("give the chat with --chat-id (message your bot, then read the id from " +
				"https://api.telegram.org/bot<token>/getUpdates)")
		}
		tok, err := inv.readSecret(ctx, "bot token", "Your bot's token, from @BotFather (input hidden): ")
		if err != nil {
			return err
		}
		inv.secrets = append(inv.secrets, string(tok))
		dest["telegram"] = map[string]any{"bot_token": string(tok), "chat_id": chat}
		clear(tok)
	case "ntfy":
		topic, tok, err := inv.readNtfy(ctx, inv.flag("with_token"))
		if err != nil {
			return err
		}
		n := map[string]any{"topic": topic}
		inv.secrets = append(inv.secrets, topic)
		if v := inv.str("server"); v != "" {
			n["server"] = v
		}
		if tok != "" {
			inv.secrets = append(inv.secrets, tok)
			n["token"] = tok
		}
		dest["ntfy"] = n
	case "webhook":
		// The URL is a bearer credential (a Slack-style webhook URL is all it takes to post), so it is read like
		// one; kelso makes a signing secret and prints it once.
		u, err := inv.readSecret(ctx, "webhook URL", "The webhook's https URL (input hidden): ")
		if err != nil {
			return err
		}
		url := strings.TrimSpace(string(u))
		clear(u)
		inv.secrets = append(inv.secrets, url)
		dest["webhook"] = map[string]any{"url": url}
	default:
		return clierr.Usage("the channel is one of " + strings.Join(notifyChannels, ", "))
	}
	var req api.NotificationSettingsUpdate
	if v := inv.str("detail"); v != "" {
		d := api.NotificationSettingsUpdateDetail(v)
		req.Detail = &d
	}
	if v := inv.str("reminder"); v != "" {
		req.Reminder = &v
	}
	if inv.res.Set["follow_up"] {
		v, _ := inv.res.Values["follow_up"].(bool)
		req.FollowUp = &v
	}
	if inv.res.Set["enabled"] {
		v, _ := inv.res.Values["enabled"].(bool)
		req.Enabled = &v
	}
	if channel == "" && req == (api.NotificationSettingsUpdate{}) {
		return clierr.Usage("nothing to change: give a channel (telegram, ntfy, webhook) or --detail, --reminder, --follow-up, --enabled")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	// A new destination is staged first, sealed and inert; the stepped-up request names it by id, so that no secret
	// is in the request the step-up approves (and keeps).
	secret := ""
	if channel != "" {
		dest["kind"] = channel
		raw, err := json.Marshal(dest)
		if err != nil {
			return err
		}
		var d api.NotificationDestination
		err = json.Unmarshal(raw, &d)
		clear(raw)
		if err != nil {
			return err
		}
		r, err := s.admin().StageNotificationDestinationWithResponse(ctx, d)
		if err := check(r, err, http.StatusCreated); err != nil {
			return err
		}
		req.Destination = &r.JSON201.Id
		if r.JSON201.WebhookSecret != nil {
			secret = *r.JSON201.WebhookSecret
		}
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPut, "/v1/me/notifications", nil, req, "Change approval notifications")
	if err != nil {
		return err
	}
	r, err := s.admin().PutNotificationSettingsWithResponse(ctx, &api.PutNotificationSettingsParams{KelsoStepUp: &hdr}, req)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if secret != "" {
		inv.note("The webhook's signing secret, shown once (verify webhook-signature with it, per Standard Webhooks):\n  %s", secret)
	}
	inv.note("Saved. Run `kelso notify test` to check that it arrives.")
	return inv.print(r.JSON200, notifyColumns)
}

// readNtfy reads the ntfy topic and, withToken, its access token: never from a flag, since on a public server the
// topic is the only access control and a flag ends up in the shell's history. From a terminal each is asked for without
// echo; from standard input the topic is the first line and the token the next.
func (inv *invocation) readNtfy(ctx context.Context, withToken bool) (topic, token string, err error) {
	if inv.env.StdinTTY && inv.env.ReadSecret != nil {
		b, err := inv.readSecret(ctx, "ntfy topic", "The ntfy topic (input hidden; on a public server, long and random): ")
		if err != nil {
			return "", "", err
		}
		topic = strings.TrimSpace(string(b))
		clear(b)
		if withToken {
			t, err := inv.readSecret(ctx, "ntfy access token", "The topic's access token (input hidden): ")
			if err != nil {
				return "", "", err
			}
			token = strings.TrimSpace(string(t))
			clear(t)
		}
	} else {
		b, err := inv.readSecret(ctx, "ntfy topic", "")
		if err != nil {
			return "", "", err
		}
		first, rest, _ := strings.Cut(string(b), "\n")
		clear(b)
		topic, token = strings.TrimSpace(first), strings.TrimSpace(rest)
		if withToken && token == "" {
			return "", "", clierr.Usage("--with-token: give the access token on the line after the topic")
		}
		if !withToken && token != "" {
			return "", "", clierr.Usage("more than the topic on standard input; a token needs --with-token")
		}
	}
	if topic == "" {
		return "", "", clierr.Usage("no ntfy topic: type it at the prompt, or give it on standard input")
	}
	return topic, token, nil
}
