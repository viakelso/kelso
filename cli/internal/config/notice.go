package config

import (
	"encoding/json"
	"time"
)

// NoticeFile is notice.json: when the CLI last looked for something to tell its person beside a command, and what it told.
const NoticeFile = "notice.json"

const (
	// noticeLook spares most commands the request. It is short, since the warning time of a short access is short too.
	noticeLook = 5 * time.Minute
	// noticeAgain spares the commands a wait for a gateway that doesn't answer.
	noticeAgain = time.Hour
	// noticeRepeat is how long a notice that was shown isn't shown again.
	noticeRepeat = 24 * time.Hour
)

type noticeState struct {
	Looked time.Time `json:"looked"`
	Failed bool      `json:"failed,omitempty"` // no answer to that look, or none yet
	// The same for an agent, which has no terminal and only an access of its own.
	OwnLooked time.Time            `json:"own_looked,omitzero"`
	OwnTold   time.Time            `json:"own_told,omitzero"`
	Shown     map[string]time.Time `json:"shown,omitempty"` // by the holder of the access, and for one that ended with its end
}

func (s Store) notices() (n noticeState) {
	if b, err := s.read(NoticeFile); err == nil {
		_ = json.Unmarshal(b, &n)
	}
	return n
}

func (s Store) saveNotices(n noticeState) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return s.write(NoticeFile, append(b, '\n'))
}

// shorterAgo reports whether at is less than d before now. A time ahead of a clock that was set back isn't.
func shorterAgo(at, now time.Time, d time.Duration) bool {
	ago := now.Sub(at)
	return ago >= 0 && ago < d
}

// NoticeDue reports whether to look now, and records it as failed until NoticesToShow has the answer: a gateway that doesn't
// answer doesn't delay each command.
func (s Store) NoticeDue(now time.Time) (bool, error) {
	n := s.notices()
	wait := noticeLook
	if n.Failed {
		wait = noticeAgain
	}
	if shorterAgo(n.Looked, now, wait) {
		return false, nil
	}
	n.Looked, n.Failed = now.UTC(), true
	return true, s.saveNotices(n)
}

// NoticesToShow takes the answer to a look: whose access ends soon, and what ended. It returns those to show now, and records them
// as shown: one that ends soon again after a day, one that ended only once.
func (s Store) NoticesToShow(now time.Time, holders, ended []string) (map[string]bool, error) {
	n := s.notices()
	due, shown := map[string]bool{}, map[string]time.Time{}
	for _, h := range holders {
		if at, ok := n.Shown[h]; ok && shorterAgo(at, now, noticeRepeat) {
			shown[h] = at
			continue
		}
		due[h], shown[h] = true, now.UTC()
	}
	for _, e := range ended {
		at, ok := n.Shown[e]
		if !ok {
			due[e], at = true, now.UTC()
		}
		shown[e] = at
	}
	n.Shown, n.Failed = shown, false
	return due, s.saveNotices(n)
}

// OwnEndDue reports whether to look now at the end of this profile's own access, and records it. It has no short interval: it is
// for commands without a terminal, of which a script or an agent may run many.
func (s Store) OwnEndDue(now time.Time) (bool, error) {
	n := s.notices()
	if shorterAgo(n.OwnLooked, now, noticeAgain) || shorterAgo(n.OwnTold, now, noticeRepeat) {
		return false, nil
	}
	n.OwnLooked = now.UTC()
	return true, s.saveNotices(n)
}

// OwnEndToTell reports whether to tell it now, and records it as told.
func (s Store) OwnEndToTell(now time.Time) (bool, error) {
	n := s.notices()
	if shorterAgo(n.OwnTold, now, noticeRepeat) {
		return false, nil
	}
	n.OwnTold = now.UTC()
	return true, s.saveNotices(n)
}
