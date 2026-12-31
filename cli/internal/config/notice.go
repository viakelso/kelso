package config

import (
	"context"
	"encoding/json"
	"time"
)

// NoticeFile is notice.json: when the CLI last looked for something to tell its person beside a command, and what it told.
const NoticeFile = "notice.json"

const noticeLock = "notice.lock"

const (
	// noticeLook spares most commands the request. It is short, since the warning time of a short access is short too.
	noticeLook = 5 * time.Minute
	// noticeAgain spares the commands a wait for a gateway that doesn't answer.
	noticeAgain = time.Hour
	// noticeRepeat is how long a notice that was shown isn't shown again.
	noticeRepeat = 24 * time.Hour
	// noticeSave is how long the one command that looked waits for the lock with its answer; the others hold it for an instant.
	noticeSave = 250 * time.Millisecond
)

type noticeState struct {
	Looked time.Time `json:"looked"`
	Failed bool      `json:"failed,omitempty"` // no answer to that look, or none yet
	// The same for an agent, which has no terminal and only an access of its own.
	OwnLooked time.Time            `json:"own_looked,omitzero"`
	OwnTold   time.Time            `json:"own_told,omitzero"`
	Shown     map[string]time.Time `json:"shown,omitempty"` // by the holder of the access, and for one that ended with its end
}

// changeNotices runs change on the stored state and stores it again if change says so. Commands run at the same time, and all of them
// would find the same notice due: the lock covers reading, deciding and writing. A notice is optional, so who can't have the lock
// within wait gets an error and says nothing.
func (s Store) changeNotices(wait time.Duration, change func(*noticeState) bool) error {
	ctx, stop := context.WithTimeout(context.Background(), wait)
	defer stop()
	unlock, err := Lock(ctx, s.path(noticeLock))
	if err != nil {
		return err
	}
	defer unlock()
	var n noticeState
	if b, err := s.read(NoticeFile); err == nil {
		_ = json.Unmarshal(b, &n)
	}
	if !change(&n) {
		return nil
	}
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
func (s Store) NoticeDue(now time.Time) (due bool, err error) {
	err = s.changeNotices(0, func(n *noticeState) bool {
		wait := noticeLook
		if n.Failed {
			wait = noticeAgain
		}
		if due = !shorterAgo(n.Looked, now, wait); due {
			n.Looked, n.Failed = now.UTC(), true
		}
		return due
	})
	return due && err == nil, err
}

// NoticesToShow takes the answer to a look: whose access ends soon, and what ended. It returns those to show now, and records them
// as shown: one that ends soon again after a day, one that ended only once.
func (s Store) NoticesToShow(now time.Time, holders, ended []string) (map[string]bool, error) {
	due, shown := map[string]bool{}, map[string]time.Time{}
	err := s.changeNotices(noticeSave, func(n *noticeState) bool {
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
		return true
	})
	if err != nil {
		return nil, err
	}
	return due, nil
}

// OwnEndDue reports whether to look now at the end of this profile's own access, and records it. It has no short interval: it is
// for commands without a terminal, of which a script or an agent may run many.
func (s Store) OwnEndDue(now time.Time) (due bool, err error) {
	err = s.changeNotices(0, func(n *noticeState) bool {
		if due = !shorterAgo(n.OwnLooked, now, noticeAgain) && !shorterAgo(n.OwnTold, now, noticeRepeat); due {
			n.OwnLooked = now.UTC()
		}
		return due
	})
	return due && err == nil, err
}

// OwnEndToTell reports whether to tell it now, and records it as told.
func (s Store) OwnEndToTell(now time.Time) (due bool, err error) {
	err = s.changeNotices(noticeSave, func(n *noticeState) bool {
		if due = !shorterAgo(n.OwnTold, now, noticeRepeat); due {
			n.OwnTold = now.UTC()
		}
		return due
	})
	return due && err == nil, err
}
