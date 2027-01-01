package browsers

import (
	"context"
	"crypto/rand"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
)

// CutChannel carries to every gateway process on the database that a host's connection must end ("cut <workspace> <host>
// <request> <number>": every connection numbered below number), and each process's word that it has ended it there
// ("done <workspace> <request> <instance>"). A host may be connected to any of them, and the one that is asked to pause
// or withdraw it doesn't know which. It also carries the order to delete the profiles of the workspace on a host ("delete
// <workspace> <host> <request> <deletion>") and the host's answer ("deleted <workspace> <request> <profiles> <failed>",
// failed the parts that are left, joined by commas, or "-"): DeleteProfiles.
const CutChannel = "browser_host_cut"

// AllOthers is CutEverywhere's word for every other gateway process.
const AllOthers = "*"

// CutWait is how long a cut waits for the word of the other gateway processes.
const CutWait = 5 * time.Second

// A process that missed a cut, or that can't reach the database, ends a host's connection within confirmWithin: it looks
// every recheckEvery whether the host is still let in on it, each look for at most lookLimit, again retryEvery after a
// look that failed, and ends the connection when no look that began within confirmWithin confirmed it.
//
// The last look that confirmed a connection began at most recheckEvery + lookLimit before an outage of the database
// began. After the outage a look that confirms begins within lookLimit + retryEvery. So an outage of up to confirmWithin
// - recheckEvery - 2 lookLimit - retryEvery = 18 seconds, less the time the database then takes to answer, ends no
// connection, whenever it begins.
const (
	recheckEvery  = 5 * time.Second
	retryEvery    = time.Second
	lookLimit     = 3 * time.Second
	confirmWithin = 30 * time.Second
)

// CutEverywhere ends a host's connections numbered below below on every gateway process on the database. The caller has
// recorded first that the host isn't let in any more, and raised the number of its connection to below, so nothing an
// older connection says counts from then on; a connection after a resume is spared. It returns the processes seen alive
// (Config.Instances) that didn't say within CutWait that the connection is gone there: on those it ends within
// confirmWithin. AllOthers stands for all of them when the cut couldn't be sent.
func (s *Service) CutEverywhere(ctx context.Context, host string, below int64) (unreached []string) {
	s.cutBelow(host, below)
	req := rand.Text()
	heard := make(chan string, 64)
	s.mu.Lock()
	s.cuts[req] = heard
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.cuts, req)
		s.mu.Unlock()
	}()
	wait := map[string]bool{}
	if err := s.tx(ctx, func(q *store.Queries) error {
		if s.cfg.Instances != nil {
			seen, err := s.cfg.Instances(ctx, q)
			if err != nil {
				return err
			}
			for _, i := range seen {
				wait[i] = true
			}
			delete(wait, s.cfg.Instance) // cut above
		}
		return q.BrowserHostCutNotify(ctx, "cut", string(s.cfg.Workspace), host+" "+req+" "+strconv.FormatInt(below, 10))
	}); err != nil {
		s.cfg.Log.ErrorContext(ctx, "browser host: the cut can't be sent", "host", host, "err", err.Error())
		return []string{AllOthers}
	}
	t := time.NewTimer(CutWait)
	defer t.Stop()
	for len(wait) > 0 {
		select {
		case i := <-heard:
			delete(wait, i)
		case <-t.C:
			return slices.Sorted(maps.Keys(wait))
		case <-ctx.Done():
			return slices.Sorted(maps.Keys(wait))
		}
	}
	return nil
}

// Heard handles what comes on CutChannel (store.Listen), and "" when the listener is back, which may have missed a cut.
func (s *Service) Heard(payload string) {
	if payload == "" {
		s.lookAgain()
		return
	}
	switch f := strings.Split(payload, " "); {
	case len(f) == 5 && f[0] == "cut" && f[1] == string(s.cfg.Workspace):
		below, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil {
			return
		}
		s.cutBelow(f[2], below)
		s.mu.Lock()
		own := s.cuts[f[3]] != nil
		s.mu.Unlock()
		if own || s.cfg.Instance == "" {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), CutWait)
			defer cancel()
			if err := s.tx(ctx, func(q *store.Queries) error {
				return q.BrowserHostCutNotify(ctx, "done", string(s.cfg.Workspace), f[3]+" "+s.cfg.Instance)
			}); err != nil {
				s.cfg.Log.Warn("browser host: can't say that its connection is cut", "host", f[2], "err", err.Error())
			}
		}()
	case len(f) == 4 && f[0] == "delete" && f[1] == string(s.cfg.Workspace):
		if deletion, err := strconv.ParseInt(f[3], 10, 64); err == nil {
			go s.deleteHere(f[2], deletion)
		}
	case len(f) == 6 && f[0] == "deleted": // of any workspace: the one that asked may be another's Service
		s.mu.Lock()
		defer s.mu.Unlock()
		for answer := range s.deletes[f[1]+" "+f[2]+" "+f[3]] {
			select {
			case answer <- f[4] + " " + f[5]:
			default:
			}
		}
	case len(f) == 4 && f[0] == "done" && f[1] == string(s.cfg.Workspace):
		s.mu.Lock()
		heard := s.cuts[f[2]]
		s.mu.Unlock()
		if heard != nil {
			select {
			case heard <- f[3]:
			default:
			}
		}
	}
}
