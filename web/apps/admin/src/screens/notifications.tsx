// Approval notifications (ADR-0054): where kelso tells the signed-in user that approvals wait for them, on a channel
// they own (their own Telegram bot, an ntfy topic, a signed webhook), and how much it says. The destination is
// write-only: the gateway seals it and shows only a hint. Saving takes a passkey step-up; the test and turning
// notifications off don't. A notification never lets anyone approve: approving stays on the approval page.

import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Field, Input, SecretField, type SecretFieldHandle, Select, Switch, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useId, useRef, useState } from "react";

import { useSession } from "../lib/session";
import { ErrorAlert, Loading, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

type Channel = "" | "telegram" | "ntfy" | "webhook";
type Update = Schemas["NotificationSettingsUpdate"];
type Destination = Schemas["NotificationDestination"];

const channelNames: Record<Exclude<Channel, "">, string> = { telegram: "Telegram (your own bot)", ntfy: "ntfy", webhook: "Webhook (Standard Webhooks)" };

const reminders = [
  { value: "0s", label: "No reminder" },
  { value: "15m0s", label: "After 15 minutes" },
  { value: "30m0s", label: "After 30 minutes" },
  { value: "1h0m0s", label: "After 1 hour" },
  { value: "4h0m0s", label: "After 4 hours" },
];

const decoder = new TextDecoder();

/** takeText reads a secret field once and zero-fills its bytes. */
function takeText(f: SecretFieldHandle | null): string {
  const b = f?.take();
  if (!b) return "";
  const s = decoder.decode(b);
  b.fill(0);
  return s.trim();
}

export function NotificationsCard() {
  const { api } = useSession();
  const stepUp = useStepUp();
  const settings = useLoad(() => api.getNotificationSettings(), [api]);
  const s = settings.data;
  const [channel, setChannel] = useState<Channel>("");
  const [chatId, setChatId] = useState("");
  const [server, setServer] = useState("https://ntfy.sh");
  const [topic, setTopic] = useState("");
  const [url, setUrl] = useState("");
  const [detail, setDetail] = useState<"" | "minimal" | "names">("");
  const [reminder, setReminder] = useState("");
  const [followUp, setFollowUp] = useState<boolean | null>(null);
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [tested, setTested] = useState(false);
  const token = useRef<SecretFieldHandle>(null);
  const ntfyToken = useRef<SecretFieldHandle>(null);
  const ids = { channel: useId(), detail: useId(), reminder: useId(), follow: useId(), enabled: useId() };

  const configured = s?.configured === true;
  const cur = {
    detail: detail || s?.detail || "minimal",
    reminder: reminder || s?.reminder || "0s",
    followUp: followUp ?? s?.follow_up ?? false,
    enabled: enabled ?? s?.enabled ?? true,
  };

  const save = useAction(async () => {
    const body: Update = {};
    let dest: Destination | null = null;
    if (channel === "telegram") {
      const bot = takeText(token.current);
      if (!bot || !chatId.trim()) throw new Error("Enter your bot's token and the chat id.");
      dest = { kind: "telegram", telegram: { bot_token: bot, chat_id: chatId.trim() } };
    } else if (channel === "ntfy") {
      if (!topic.trim()) throw new Error("Enter the topic.");
      dest = { kind: "ntfy", ntfy: { server: server.trim() || undefined, topic: topic.trim() } };
      const t = takeText(ntfyToken.current);
      if (t) dest.ntfy!.token = t;
    } else if (channel === "webhook") {
      if (!url.trim()) throw new Error("Enter the webhook URL.");
      dest = { kind: "webhook", webhook: { url: url.trim() } };
    } else if (!configured) {
      throw new Error("Choose where notifications go.");
    }
    // A new destination is staged first, sealed and inert; the step-up signs only its id (ADR-0054 §7).
    let newSecret: string | null = null;
    let hint = s?.hint ?? "unchanged";
    if (dest) {
      const staged = await api.stageNotificationDestination(dest);
      body.destination = staged.id;
      hint = staged.hint;
      newSecret = staged.webhook_secret ?? null;
    }
    if (detail) body.detail = detail;
    if (reminder) body.reminder = reminder;
    if (followUp !== null) body.follow_up = followUp;
    if (enabled !== null) body.enabled = enabled;
    const lines = [
      { label: "Destination", value: hint },
      { label: "Content", value: cur.detail === "names" ? "count, who asked and the kind of action" : "count and link only" },
    ];
    await api.putNotificationSettings(body, stepUp({ title: "Change approval notifications", lines }));
    setSecret(newSecret);
    setChannel("");
    setDetail("");
    setReminder("");
    setFollowUp(null);
    setEnabled(null);
    setTested(false);
    settings.reload();
  });
  const test = useAction(async () => {
    setTested(false);
    try {
      await api.testNotification();
      setTested(true);
    } finally {
      settings.reload({ background: true });
    }
  });
  const off = useAction(async () => {
    await api.deleteNotificationSettings();
    setSecret(null);
    settings.reload();
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle>Approval notifications</CardTitle>
        <CardDescription>
          Learn on your phone within seconds that a request waits for you. A notification says how many requests wait and links to the approvals page; approving always happens there, with your passkey. It also tells you when an agent, an app or a device of yours stops working soon.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {settings.loading && !s ? <Loading what="notification settings" /> : null}
        <ErrorAlert error={settings.error} />
        {configured ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm" data-testid="notify-status">
            <dt className="text-muted-foreground">Destination</dt>
            <dd>{s?.hint}</dd>
            <dt className="text-muted-foreground">Status</dt>
            <dd data-testid="notify-state">
              {s?.failing ? (
                <span className="text-destructive">failing: the destination refused delivery ({s.last_error}); nothing is sent until you change it or a test gets through</span>
              ) : s?.enabled ? (
                "on"
              ) : (
                "off"
              )}
            </dd>
            <dt className="text-muted-foreground">Last sent</dt>
            <dd>{s?.last_sent_at ? when(s.last_sent_at) : "never"}</dd>
            {s?.last_test_at ? (
              <>
                <dt className="text-muted-foreground">Last test</dt>
                <dd>{when(s.last_test_at)}</dd>
              </>
            ) : null}
            {s?.last_ok_at ? (
              <>
                <dt className="text-muted-foreground">Last delivered</dt>
                <dd>{when(s.last_ok_at)}</dd>
              </>
            ) : null}
            {s?.last_error ? (
              <>
                <dt className="text-muted-foreground">Last error</dt>
                <dd>
                  <Code>{s.last_error}</Code>
                  {s.failures ? ` (${s.failures} in a row)` : null}
                </dd>
              </>
            ) : null}
          </dl>
        ) : (
          <p className="text-sm text-muted-foreground">Not set up. Choose a channel below.</p>
        )}
        {secret ? (
          <Alert data-testid="webhook-secret">
            <p>
              The webhook&apos;s signing secret, shown once. Verify <Code>webhook-signature</Code> with it as the Standard Webhooks libraries do:
            </p>
            <Code>{secret}</Code>
          </Alert>
        ) : null}
        <form
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void save.run();
          }}
        >
          <Field label={configured ? "Change the destination" : "Channel"} htmlFor={ids.channel}>
            <Select id={ids.channel} value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
              <option value="">{configured ? "Keep the current destination" : "Choose…"}</option>
              <option value="telegram">{channelNames.telegram}</option>
              <option value="ntfy">{channelNames.ntfy}</option>
              <option value="webhook">{channelNames.webhook}</option>
            </Select>
          </Field>
          {channel === "telegram" ? (
            <div className="flex flex-col gap-3 rounded-md border p-3" data-testid="notify-telegram">
              <ol className="list-decimal pl-5 text-sm text-muted-foreground">
                <li>In Telegram, create a bot with @BotFather and copy its token.</li>
                <li>Send your bot any message, then open https://api.telegram.org/bot&lt;token&gt;/getUpdates and copy chat.id.</li>
              </ol>
              <SecretField ref={token} name="telegram-bot-token" label="Bot token" hint="Sealed on the gateway; it is never shown again." required />
              <Field label="Chat id" htmlFor="notify-chat">
                <Input id="notify-chat" value={chatId} onChange={(e) => setChatId(e.target.value)} placeholder="123456789" inputMode="numeric" maxLength={64} />
              </Field>
            </div>
          ) : null}
          {channel === "ntfy" ? (
            <div className="flex flex-col gap-3 rounded-md border p-3" data-testid="notify-ntfy">
              <Field label="Server" htmlFor="notify-server">
                <Input id="notify-server" value={server} onChange={(e) => setServer(e.target.value)} maxLength={512} />
              </Field>
              <Field label="Topic" htmlFor="notify-topic">
                <Input id="notify-topic" value={topic} onChange={(e) => setTopic(e.target.value)} maxLength={64} />
              </Field>
              <p className="text-sm text-muted-foreground">On a public server anyone who knows the topic reads it: make it long and random, or protect it with an access token.</p>
              <SecretField ref={ntfyToken} name="ntfy-token" label="Access token (optional)" />
            </div>
          ) : null}
          {channel === "webhook" ? (
            <div className="flex flex-col gap-3 rounded-md border p-3" data-testid="notify-webhook">
              <Field label="URL" htmlFor="notify-url">
                <Input id="notify-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://hooks.example.org/kelso" maxLength={2048} />
              </Field>
              <p className="text-sm text-muted-foreground">kelso signs every request (Standard Webhooks) with a secret it makes and shows you once.</p>
            </div>
          ) : null}
          <Field label="Content" htmlFor={ids.detail}>
            <Select id={ids.detail} value={cur.detail} onChange={(e) => setDetail(e.target.value as "minimal" | "names")}>
              <option value="minimal">Count and link only (recommended)</option>
              <option value="names">Also who asked and the kind of action</option>
            </Select>
          </Field>
          <p className="text-sm text-muted-foreground">
            Never sent: previews, arguments, summaries, or any text from your services. Telegram or the ntfy server sees what is sent, and so does your lock screen.
          </p>
          <Field label="Reminder while requests still wait" htmlFor={ids.reminder}>
            <Select id={ids.reminder} value={cur.reminder} onChange={(e) => setReminder(e.target.value)}>
              {reminders.some((r) => r.value === cur.reminder) ? null : <option value={cur.reminder}>After {cur.reminder}</option>}
              {reminders.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </Select>
          </Field>
          <div className="flex items-center gap-2">
            <Switch id={ids.follow} checked={cur.followUp} onChange={setFollowUp} labelledBy={`${ids.follow}-l`} />
            <span id={`${ids.follow}-l`} className="text-sm">
              Say so when nothing waits any more
            </span>
          </div>
          <p className="-mt-2 text-sm text-muted-foreground" data-testid="notify-follow-hint">
            Telegram edits its last message in place, without a new alert, so the chat shows what still waits; ntfy and a webhook get one short message.
          </p>
          {configured ? (
            <div className="flex items-center gap-2">
              <Switch id={ids.enabled} checked={cur.enabled} onChange={setEnabled} labelledBy={`${ids.enabled}-l`} />
              <span id={`${ids.enabled}-l`} className="text-sm">
                Notifications on
              </span>
            </div>
          ) : null}
          <ErrorAlert error={save.error} />
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={save.busy}>
              Save with passkey
            </Button>
            {configured ? (
              <>
                <Button type="button" variant="outline" disabled={test.busy} onClick={() => void test.run()}>
                  Send a test notification
                </Button>
                <Button type="button" variant="destructive" disabled={off.busy} onClick={() => void off.run()}>
                  Turn off and forget
                </Button>
              </>
            ) : null}
          </div>
          {tested ? <p className="text-sm text-muted-foreground" role="status">Test sent. If it doesn&apos;t arrive, the last error above says why.</p> : null}
          <ErrorAlert error={test.error} />
          <ErrorAlert error={off.error} />
        </form>
      </CardContent>
    </Card>
  );
}
