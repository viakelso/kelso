package fakes

import (
	"slices"
	"strings"
	"time"
)

// SlackActivity is a mutable conversation for the long-read conformance suite.
type SlackActivity struct {
	s       *Slack
	channel string
}

// Activity starts an empty conversation visible to the fixture's user and bot.
func (s *Slack) Activity(channel string) *SlackActivity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.ContainsFunc(s.channels, func(c *SlackChannel) bool { return c.ID == channel }) {
		s.channels = append(s.channels, &SlackChannel{ID: channel, Name: "activity", members: []string{SlackUserID, SlackBotUserID}})
	}
	s.messages[channel] = nil
	return &SlackActivity{s: s, channel: channel}
}

// Write adds one message or reply, of size bytes, at a unique Slack timestamp.
func (a *SlackActivity) Write(parent string, at time.Time, size int) string {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	ts := a.s.uniqueTS(a.channel, at)
	m := SlackMessage{Type: "message", User: SlackUserID, TS: ts, Text: strings.Repeat("x", size), ThreadTS: parent}
	if p := a.s.message(a.channel, parent); p != nil {
		p.ThreadTS = p.TS
		p.ReplyCount++
		p.LatestReply = ts
	}
	a.s.messages[a.channel] = append(a.s.messages[a.channel], m)
	slices.SortStableFunc(a.s.messages[a.channel], func(x, y SlackMessage) int { return cmpTS(x.TS, y.TS) })
	return ts
}

// Edit changes text and its version without moving the message in the creation-time list.
func (a *SlackActivity) Edit(ts string, at time.Time) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if m := a.s.message(a.channel, ts); m != nil {
		m.Text = "changed " + m.Text
		m.Edited = &SlackEdited{User: SlackUserID, TS: SlackTS(at)}
	}
}

// Remove deletes a message and its thread, or one reply, and refreshes the surviving parents' metadata.
func (a *SlackActivity) Remove(ts string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	items := slices.DeleteFunc(a.s.messages[a.channel], func(m SlackMessage) bool { return m.TS == ts || m.ThreadTS == ts })
	for i := range items {
		if items[i].ThreadTS != "" && items[i].ThreadTS != items[i].TS {
			continue
		}
		items[i].ReplyCount, items[i].LatestReply = 0, ""
		for _, m := range items {
			if m.ThreadTS == items[i].TS && m.TS != items[i].TS {
				items[i].ReplyCount++
				if cmpTS(m.TS, items[i].LatestReply) > 0 {
					items[i].LatestReply = m.TS
				}
			}
		}
	}
	a.s.messages[a.channel] = items
}

// Versions returns the current versions of the messages that remain.
func (a *SlackActivity) Versions() map[string]string {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	out := map[string]string{}
	for _, m := range a.s.messages[a.channel] {
		v := m.TS
		if m.Edited != nil {
			v = m.Edited.TS
		}
		out[m.TS] = v
	}
	return out
}

// ReplyHints changes only a parent's hints, so a reader can be checked against missing or contradictory metadata.
func (a *SlackActivity) ReplyHints(ts, latest, seen string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if m := a.s.message(a.channel, ts); m != nil {
		m.LatestReply, m.Replies = latest, nil
		if seen != "" {
			m.Replies = []SlackReplyHint{{TS: seen}}
		}
	}
}

// Broadcast makes a reply visible in the channel history as well as in its thread.
func (a *SlackActivity) Broadcast(ts string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if m := a.s.message(a.channel, ts); m != nil {
		m.Subtype = "thread_broadcast"
	}
}

// RemoveParent preserves Slack's hidden discovery entry and surviving thread hints.
func (a *SlackActivity) RemoveParent(ts string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if m := a.s.message(a.channel, ts); m != nil {
		m.Hidden, m.Subtype, m.Text = true, "tombstone", ""
		m.Blocks, m.Attachments = nil, nil
	}
}
