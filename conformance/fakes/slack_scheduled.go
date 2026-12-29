package fakes

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// Scheduled messages (09 Items kelso keeps alive): chat.scheduleMessage,
// chat.scheduledMessages.list and chat.deleteScheduledMessage as Slack documents them. A scheduled message belongs
// to the token's account that scheduled it, which alone lists and deletes it; post_at must be in the future and at
// most SlackScheduleHorizon ahead (time_in_past, time_too_far). The fake's time is the env's clock. Nothing posts by
// itself: a test that wants the post moves the clock and calls PostDue.

// SlackScheduledSoon is the bot's message scheduled for soon in #general, a fixture: no draft.
const SlackScheduledSoon = "Q0KELSOSOON"

// SlackScheduleHorizon is how far ahead Slack schedules a message: 120 days.
const SlackScheduleHorizon = 120 * 24 * time.Hour

// SlackScheduled is a scheduled message of the fake.
type SlackScheduled struct {
	ID, Channel, Text, ThreadTS string
	PostAt, Created             int64
	Account                     string
	Bot                         bool
}

func (s *Slack) now() time.Time {
	if s.clock != nil {
		return s.clock.Now()
	}
	return ScriptEpoch
}

// Scheduled returns the scheduled messages, oldest first.
func (s *Slack) Scheduled() []SlackScheduled {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scheduled)
}

// ScheduleAs adds a scheduled message for an account (a test's fixture: one scheduled in Slack's own composer).
func (s *Slack) ScheduleAs(account, channel, text string, postAt time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextSched++
	id := fmt.Sprintf("Q0KELSO%04d", s.nextSched)
	s.scheduled = append(s.scheduled, SlackScheduled{ID: id, Channel: channel, Text: text, PostAt: postAt.Unix(),
		Created: s.now().Unix(), Account: account})
	return id
}

func (s *Slack) chatScheduleMessage(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "chat:write") {
		return
	}
	p := params(r)
	c := s.channel(w, r, g, true)
	if c == nil {
		return
	}
	if p.Get("text") == "" {
		slackErr(w, "no_text")
		return
	}
	at, err := strconv.ParseInt(p.Get("post_at"), 10, 64)
	now := s.now()
	switch {
	case err != nil:
		slackErr(w, "invalid_time")
		return
	case at <= now.Unix():
		slackErr(w, "time_in_past")
		return
	case at > now.Add(SlackScheduleHorizon).Unix():
		slackErr(w, "time_too_far")
		return
	}
	s.nextSched++
	m := SlackScheduled{ID: fmt.Sprintf("Q0KELSO%04d", s.nextSched), Channel: c.ID, Text: p.Get("text"),
		ThreadTS: p.Get("thread_ts"), PostAt: at, Created: now.Unix(), Account: g.Account, Bot: g.Bot}
	s.scheduled = append(s.scheduled, m)
	writeJSON(w, http.StatusOK, scheduledAnswer(m, g))
}

// scheduledAnswer is chat.scheduleMessage's answer in the shape live Slack gives it: post_at is a JSON number
// (Slack's documentation shows a string of digits), and the message is a delayed_message with the poster's ids and
// a rich text block of its text.
func scheduledAnswer(m SlackScheduled, g Grant) map[string]any {
	msg := map[string]any{"type": "delayed_message", "text": m.Text, "user": g.Account, "team": SlackTeamID,
		"blocks": []any{map[string]any{"type": "rich_text", "block_id": "kelso", "elements": []any{
			map[string]any{"type": "rich_text_section", "elements": []any{map[string]any{"type": "text", "text": m.Text}}}}}}}
	if g.Bot {
		msg["bot_id"], msg["app_id"] = SlackBotID, SlackAppID
		msg["bot_profile"] = map[string]any{"id": SlackBotID, "app_id": SlackAppID, "name": "kelso-bot",
			"deleted": false, "updated": 1768400100, "team_id": SlackTeamID}
	}
	if m.ThreadTS != "" {
		msg["thread_ts"] = m.ThreadTS
	}
	return map[string]any{"ok": true, "scheduled_message_id": m.ID, "channel": m.Channel, "post_at": m.PostAt,
		"message": msg}
}

func (s *Slack) chatScheduledMessagesList(w http.ResponseWriter, r *http.Request, g Grant) {
	p := params(r)
	limit, _ := strconv.Atoi(p.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	start, _ := strconv.Atoi(p.Get("cursor"))
	var mine []map[string]any
	for _, m := range s.scheduled {
		if m.Account != g.Account || (p.Get("channel") != "" && m.Channel != p.Get("channel")) {
			continue
		}
		mine = append(mine, map[string]any{"id": m.ID, "channel_id": m.Channel, "post_at": m.PostAt,
			"date_created": m.Created, "text": m.Text})
	}
	next := ""
	if start > len(mine) {
		start = len(mine)
	}
	page := mine[start:]
	if len(page) > limit {
		page, next = page[:limit], strconv.Itoa(start+limit)
	}
	if page == nil {
		page = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scheduled_messages": page,
		"response_metadata": map[string]any{"next_cursor": next}})
}

func (s *Slack) chatDeleteScheduledMessage(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "chat:write") {
		return
	}
	p := params(r)
	i := slices.IndexFunc(s.scheduled, func(m SlackScheduled) bool {
		return m.ID == p.Get("scheduled_message_id") && m.Channel == p.Get("channel") && m.Account == g.Account
	})
	if i < 0 {
		slackErr(w, "invalid_scheduled_message_id")
		return
	}
	s.scheduled = slices.Delete(s.scheduled, i, i+1)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
