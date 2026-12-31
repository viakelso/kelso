package watch

import (
	"slices"
	"time"

	"viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Mail IDLE (32 IDLE): the scheduler as the mail transport's idler sees it (mail.IdleHooks). The idler holds an
// IDLE session per watched folder and asks for a poll when the server says the folder changed; the poll itself is
// the ordinary one, from the committed cursor, so IDLE changes only when it comes.

var _ mail.IdleHooks = (*PollScheduler)(nil)

// IdleFolders implements mail.IdleHooks: the folders of the live sources whose kind polls a mail folder
// (imap.changes).
func (s *PollScheduler) IdleFolders() []mail.IdleFolder {
	now := uint64(max(s.c.Clock.Now().Unix(), 0))
	s.mu.Lock()
	recs := make([]brokerlocal.SourceRecord, 0, len(s.srcs))
	for _, src := range s.srcs {
		if src.rec.Exp > now && !src.rec.Removal() {
			recs = append(recs, src.rec)
		}
	}
	s.mu.Unlock()
	var out []mail.IdleFolder
	for _, r := range recs {
		conn, ok, err := s.c.State.Record(r.Con)
		if err != nil || !ok || conn.Status != brokerlocal.StatusActive {
			continue // a disabled connection's polls are refused; it holds no IDLE session either
		}
		m, spec, ok := specOf(s.c.State.Manifests(), conn, r.Kind)
		if !ok || !m.Manifest.IsMail() || spec.Request.Verb != mailwire.VerbChanges {
			continue
		}
		args, err := DecodeArgs(r.Args)
		if err != nil {
			continue
		}
		folder, _ := args["folder"].(string)
		if folder == "" {
			continue
		}
		slot := spec.Request.Slot
		if slot == "" {
			slot = brokerlocal.SlotDefault
		}
		if !slices.Contains(conn.Slots, slot) {
			continue
		}
		if op, ok := m.Router.Op(spec.Op); !ok || op.Kind != manifest.KindRead {
			continue
		}
		out = append(out, mail.IdleFolder{Con: r.Con, Slot: slot, Folder: folder, Sources: []string{r.ID}, For: []string{r.For()},
			Cap: time.Duration(r.CapS) * time.Second})
	}
	return out
}

// PollNow implements mail.IdleHooks: each source is due at once, or right after the poll it runs now, unless it is
// in failure backoff or the service asked for a longer wait.
func (s *PollScheduler) PollNow(ids []string) {
	now := s.c.Clock.Now()
	s.mu.Lock()
	for _, id := range ids {
		// A source in failure backoff keeps it: a server that drops and takes IDLE again must not turn each
		// reconnect into a poll of a failing source.
		if src, ok := s.srcs[id]; ok && src.failures == 0 {
			src.again = true
			src.due, src.regular = minTime(src.due, now), time.Time{}
		}
	}
	s.mu.Unlock()
	s.poke()
}

// IdleStatus implements mail.IdleHooks: a watched folder without an IDLE session is degraded (reason sessions)
// with the latency its polls meet; "" clears it.
func (s *PollScheduler) IdleStatus(ids []string, reason string, expected time.Duration) {
	st := ""
	if reason != "" {
		st = StateDegraded
	}
	for _, id := range ids {
		s.StreamStatus(id, st, reason, expected)
	}
}
