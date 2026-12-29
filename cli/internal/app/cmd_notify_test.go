package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// TestNotifyCommands: the bot token comes from standard input, never a flag, reaches the gateway in a staged
// destination, never in the step-up's request nor the output; preferences change without a destination; off and
// test need no step-up.
func TestNotifyCommands(t *testing.T) {
	h := newHarness(t)
	h.login()
	if r := h.run("notify", "show"); r.code != 4 || !strings.Contains(r.err, "insufficient_scope") {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}
	h.loginAdmin()
	if r := h.run("notify", "show"); r.code != 0 || !strings.Contains(r.err, "No notifications are set") {
		t.Fatalf("show: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("notify", "set", "telegram"); r.code == 0 || !strings.Contains(r.err, "--chat-id") {
		t.Fatalf("without a chat: %d %s", r.code, r.err)
	}
	if r := h.run("notify", "set", "ntfy", "--chat-id", "1"); r.code == 0 {
		t.Fatalf("a telegram flag for ntfy: %d %s", r.code, r.err)
	}
	token := canary.TelegramBot("cli")
	r := h.runIn(token+"\n", "notify", "set", "telegram", "--chat-id", "123456789", "--reminder", "30m")
	if r.code != 0 || len(h.g.NotifyPuts) != 1 || len(h.g.StepUpSummaries) != 1 {
		t.Fatalf("set: %d %s %s", r.code, r.out, r.err)
	}
	put := h.g.NotifyPuts[0]
	id, _ := put["destination"].(string)
	if !strings.HasPrefix(id, "nds_") || put["reminder"] != "30m" || len(put) != 2 {
		t.Fatalf("body %v", put)
	}
	raw, _ := json.Marshal(put)
	canary.AssertAbsent(t, "stepped-up request", raw)
	canary.AssertAbsent(t, "step-up summary", []byte(strings.Join(h.g.StepUpSummaries, "\n")))
	if h.g.Notify.Kind == nil || *h.g.Notify.Kind != "telegram" || len(h.g.NotifyStaged) != 0 {
		t.Fatalf("settings %+v, staged %v", h.g.Notify, h.g.NotifyStaged)
	}
	// runIn fails the test if the canary reaches stdout or stderr.
	if r := h.run("notify", "set", "--detail", "names", "--no-follow-up"); r.code != 0 {
		t.Fatalf("prefs: %d %s", r.code, r.err)
	}
	if put := h.g.NotifyPuts[1]; put["detail"] != "names" || put["follow_up"] != false || put["destination"] != nil {
		t.Fatalf("prefs body %v", put)
	}
	// A webhook URL is a bearer credential (a Slack-style URL is all it takes to post): never a flag, read like a
	// secret, and never shown back.
	hook := "https://hooks.example.org/services/" + canary.New("webhook")
	if r := h.run("notify", "set", "webhook", "--url", hook); r.code == 0 {
		t.Fatal("a webhook URL flag was accepted")
	}
	if r := h.runIn("", "notify", "set", "webhook"); r.code == 0 || !strings.Contains(r.err, "no webhook URL") {
		t.Fatalf("without a URL: %d %s", r.code, r.err)
	}
	r = h.runIn(hook+"\n", "notify", "set", "webhook")
	if r.code != 0 || !strings.Contains(r.err, "whsec_") || strings.Contains(r.out, "whsec_") || strings.Contains(r.out+r.err, hook) {
		t.Fatalf("webhook: the secret is shown once, as a note, the URL never: %d %s %s", r.code, r.out, r.err)
	}
	if strings.Contains(strings.Join(h.g.StepUpSummaries, "\n"), hook) {
		t.Fatal("the webhook URL is in the step-up summary")
	}
	// The ntfy topic, like a token, never comes from a flag (it would end up in the shell's history).
	if r := h.run("notify", "set", "ntfy", "--topic", "kelso-x"); r.code == 0 {
		t.Fatal("a topic flag was accepted")
	}
	if r := h.runIn("", "notify", "set", "ntfy"); r.code == 0 || !strings.Contains(r.err, "no ntfy topic") {
		t.Fatalf("without a topic: %d %s", r.code, r.err)
	}
	if r := h.runIn("kelso-x\nextra\n", "notify", "set", "ntfy"); r.code == 0 || !strings.Contains(r.err, "--with-token") {
		t.Fatalf("a token without --with-token: %d %s", r.code, r.err)
	}
	topic := "kelso-7f3a9c1d2e4b5a6978"
	r = h.runIn(topic+"\ntk_secret\n", "notify", "set", "ntfy", "--with-token", "--server", "https://ntfy.example.org")
	if r.code != 0 || strings.Contains(r.out+r.err, topic) || strings.Contains(r.out+r.err, "tk_secret") {
		t.Fatalf("ntfy: %d %s %s", r.code, r.out, r.err)
	}
	if strings.Contains(strings.Join(h.g.StepUpSummaries, "\n"), topic) {
		t.Fatal("the topic is in the step-up summary")
	}
	if h.g.Notify.Kind == nil || *h.g.Notify.Kind != "ntfy" {
		t.Fatalf("settings %+v", h.g.Notify)
	}
	if r := h.run("notify", "test"); r.code != 0 || h.g.NotifyTests != 1 {
		t.Fatalf("test: %d %s", r.code, r.err)
	}
	if r := h.run("notify", "off"); r.code != 0 || h.g.Notify.Configured {
		t.Fatalf("off: %d %s", r.code, r.err)
	}
	if r := h.run("notify", "set"); r.code == 0 {
		t.Fatal("an empty set was sent")
	}
}

// TestNotifyNtfyTopicPrompt: on a terminal the topic, then the token, is asked for without echo.
func TestNotifyNtfyTopicPrompt(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	topic := "kelso-0a1b2c3d4e5f6a7b8c"
	var prompts []string
	answers := []string{topic, "tk_secret"}
	h.stdinTTY = true
	h.readSecret = func(_ context.Context, prompt string) ([]byte, error) {
		prompts = append(prompts, prompt)
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}
	r := h.run("notify", "set", "ntfy", "--with-token")
	if r.code != 0 || len(prompts) != 2 || !strings.Contains(prompts[0], "topic") || strings.Contains(r.out+r.err, topic) {
		t.Fatalf("ntfy: %d %s %s, prompts %q", r.code, r.out, r.err, prompts)
	}
	if h.g.Notify.Kind == nil || *h.g.Notify.Kind != "ntfy" {
		t.Fatalf("settings %+v", h.g.Notify)
	}
}
