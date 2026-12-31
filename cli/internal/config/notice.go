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
	Looked time.Time            `json:"looked"`
	Failed bool                 `json:"failed,omitempty"` // no answer to that look, or none yet
	Shown  map[string]time.Time `json:"shown,omitempty"`  // by the holder of the access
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

// NoticesToShow takes the answer to a look, the holders whose access ends soon. It returns those whose notice wasn't shown in the last day, and records them as shown.
func (s Store) NoticesToShow(now time.Time, holders []string) (map[string]bool, error) {
	n := s.notices()
	due, shown := map[string]bool{}, map[string]time.Time{}
	for _, h := range holders {
		if at, ok := n.Shown[h]; ok && shorterAgo(at, now, noticeRepeat) {
			shown[h] = at
			continue
		}
		due[h], shown[h] = true, now.UTC()
	}
	n.Shown, n.Failed = shown, false
	return due, s.saveNotices(n)
}
