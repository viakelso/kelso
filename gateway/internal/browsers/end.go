package browsers

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/gateway/internal/store"
)

// endWait is how long the process that has a host's connection waits for the host to delete its profiles. The host
// waits up to 2 minutes for its browsers to end before it answers.
const endWait = 3 * time.Minute

// ErrNoAnswer says that no gateway process got the host's answer: it may not be connected, or its connection ended,
// or the caller's context ended, also while the order was being given.
var ErrNoAnswer = errors.New("browsers: the browser host hasn't answered; it may not be connected")

// DeleteProfiles orders a host to delete everything it has of the workspace, in the final step of the workspace's deletion
// (38 The end of a workspace), and waits for its answer until ctx ends. The gateway process that has the host's
// connection gives the order (CutChannel). It returns how many profiles went, and an error unless the host has confirmed
// that nothing of the workspace is left: then the order has to be given again. deletion is the number of the deletion,
// which the host keeps.
func (s *Service) DeleteProfiles(ctx context.Context, host string, deletion int64) (profiles int, err error) {
	req := rand.Text()
	answer := make(chan string, 1)
	s.mu.Lock()
	s.deletes[req] = answer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.deletes, req)
		s.mu.Unlock()
	}()
	if err := s.tx(ctx, func(q *store.Queries) error {
		return q.BrowserHostCutNotify(ctx, "delete", string(s.cfg.Workspace), host+" "+req+" "+strconv.FormatInt(deletion, 10))
	}); err != nil {
		if ctx.Err() != nil {
			// The order may have gone out all the same, with the commit: nobody knows what the host did.
			return 0, ErrNoAnswer
		}
		return 0, err
	}
	select {
	case a := <-answer:
		n, failed, _ := strings.Cut(a, " ")
		profiles, _ = strconv.Atoi(n)
		if failed != "-" {
			return profiles, fmt.Errorf("browsers: the browser host couldn't delete everything: %s", failed)
		}
		return profiles, nil
	case <-ctx.Done():
		return 0, ErrNoAnswer
	}
}

// deleteHere gives a host the order of DeleteProfiles if this process has its connection, and says the answer on
// CutChannel.
func (s *Service) deleteHere(host, req string, deletion int64) {
	ctx, cancel := context.WithTimeout(context.Background(), endWait)
	defer cancel()
	a, err := s.line(host).end(ctx, &v1.DeleteProfiles{WorkspaceId: string(s.cfg.Workspace), Deletion: uint64(deletion)}) //nolint:gosec // a deletion's number is positive
	if err != nil {
		return // another process has the connection, or it ended: the order is given again
	}
	failed := make([]string, 0, len(a.GetFailed()))
	for _, p := range a.GetFailed() {
		failed = append(failed, strings.ToLower(strings.TrimPrefix(p.String(), "PART_")))
	}
	said := "-"
	if len(failed) > 0 {
		said = strings.Join(failed, ",")
	}
	if err := s.tx(ctx, func(q *store.Queries) error {
		return q.BrowserHostCutNotify(ctx, "deleted", string(s.cfg.Workspace), req+" "+strconv.FormatUint(uint64(a.GetProfiles()), 10)+" "+said)
	}); err != nil {
		s.cfg.Log.Warn("browser host: the answer to the end of the workspace can't be passed on", "host", host, "err", err.Error())
	}
}

var errNoConnection = errors.New("browsers: no connection here")

// order is an order of end that waits for its answer.
type order struct {
	on     *conn
	asked  *v1.DeleteProfiles
	answer chan *v1.ProfilesDeleted
}

// end sends the order to the host's connection, if it has one here, and waits for its answer.
func (l *line) end(ctx context.Context, d *v1.DeleteProfiles) (*v1.ProfilesDeleted, error) {
	answer := make(chan *v1.ProfilesDeleted, 1)
	l.mu.Lock()
	if l.conn == nil {
		l.mu.Unlock()
		return nil, errNoConnection
	}
	l.asked++
	id := l.asked
	l.ends[id] = &order{on: l.conn, asked: d, answer: answer}
	d.RequestId = id
	l.sendLocked(&v1.GatewayFrame{Frame: &v1.GatewayFrame_DeleteProfiles{DeleteProfiles: d}})
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.ends, id)
	}()
	select {
	case a, ok := <-answer:
		if !ok {
			return nil, errors.New("browsers: the connection ended")
		}
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ended takes the host's answer to an order of end, if it came on the connection that was given the order and names its
// workspace and deletion. Request ids are those of one gateway process and one connection: without the other two an
// answer to an older order, given by another process or on an earlier connection, could confirm this one.
func (l *line) ended(c *conn, a *v1.ProfilesDeleted) {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.ends[a.GetRequestId()]
	if o == nil || o.on != c || a.GetWorkspaceId() != o.asked.GetWorkspaceId() || a.GetDeletion() != o.asked.GetDeletion() {
		return
	}
	delete(l.ends, a.GetRequestId())
	o.answer <- a
}
