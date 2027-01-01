package notify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	// endsEvery is the least time between two messages about ends, but for an end that comes before the next one.
	endsEvery = 24 * time.Hour
	// endsMaxBackoff is longer than that of approvals: a receiver that refuses only this message is asked for days.
	endsMaxBackoff = time.Hour
)

// tellEnds tells u which of their accesses end soon: one message a day names all of them. Its state is its own, and a failure is
// logged and not returned: a pause of the round, or of the destination, would hold up what waits for an approval. A message that
// was delivered but not recorded is sent again.
func (s *Service) tellEnds(ctx context.Context, wsp core.WorkspaceID, u core.UserID, row store.NotifySetting, st *store.NotifyRecordParams, ps *pass, now time.Time) int {
	if s.cfg.Accesses == nil {
		return 0
	}
	if row.EndsRetryAt != nil && now.Before(*row.EndsRetryAt) {
		ps.due(*row.EndsRetryAt)
		return 0
	}
	sent, err := s.sendEnds(ctx, wsp, u, row, ps, now)
	if sent > 0 {
		st.EndsSentAt = ptr(now)
	}
	st.EndsFailures, st.EndsRetryAt = 0, nil
	if err != nil {
		st.EndsFailures = row.EndsFailures + 1
		st.EndsRetryAt = ptr(now.Add(backoff(st.EndsFailures, endsMaxBackoff)))
		ps.due(*st.EndsRetryAt)
		s.cfg.Log.WarnContext(ctx, "the message about accesses that end soon failed, kelso tries again", "workspace", string(wsp),
			"user", string(u), "code", CodeOf(err), "failures", st.EndsFailures)
	}
	return sent
}

func (s *Service) sendEnds(ctx context.Context, wsp core.WorkspaceID, u core.UserID, row store.NotifySetting, ps *pass, now time.Time) (int, error) {
	ends, err := s.cfg.Accesses.NearEnds(ctx, wsp, u)
	if err != nil {
		return 0, err
	}
	fresh := slices.DeleteFunc(slices.Clone(ends), func(e core.NearEnd) bool { return e.Told })
	if len(fresh) == 0 {
		return 0, nil
	}
	if row.EndsSentAt != nil {
		if next := row.EndsSentAt.Add(endsEvery); now.Before(next) && !fresh[0].End.At.Before(next) {
			ps.due(next)
			return 0, nil
		}
	}
	dest, err := s.open(ctx, wsp, u, row)
	if err != nil {
		return 0, err
	}
	n := Notification{Workspace: wsp, User: u, Kind: KindEnding, Count: len(ends), Ends: ends[0].End.At, Link: s.cfg.Origin + "/",
		Time: now, Dest: dest, ID: endsID(fresh)}
	for _, e := range ends {
		n.IdleLimit = max(n.IdleLimit, e.End.WorkspaceIdle())
		if e.OfWorkspace {
			n.OfWorkspace++
		}
	}
	if row.Detail == DetailNames {
		for _, e := range ends[:min(len(ends), MaxLines)] {
			who := cmp.Or(CleanName(e.Name), CleanName(e.Holder))
			if e.OfWorkspace {
				who += " (agent of the workspace)"
			}
			n.Lines = append(n.Lines, Line{Who: who, Ends: e.End.At})
		}
		n.Others = len(ends) - len(n.Lines)
	}
	sctx, cancel := context.WithTimeout(ctx, SendTimeout)
	defer cancel()
	if _, err := s.cfg.Notifier.Notify(sctx, n); err != nil {
		return 0, err
	}
	return 1, s.cfg.Accesses.ToldEnds(ctx, wsp, u, ends)
}

// endsID names the message that tells of these ends and of the limit it names, the same for each try. One that says again what an
// earlier one said, after another in between, has a name of its own: a receiver drops a name it knows.
func endsID(ends []core.NearEnd) string {
	of := make([]string, len(ends))
	for i, e := range ends {
		of[i] = string(e.Family) + " " + strconv.FormatInt(e.End.At.Unix(), 10) + " " + strconv.FormatInt(int64(e.End.WorkspaceIdle()/time.Second), 10) +
			" " + strconv.Itoa(e.Notice)
	}
	slices.Sort(of)
	sum := sha256.Sum256([]byte(strings.Join(of, "\n")))
	return "msg_" + hex.EncodeToString(sum[:12])
}
