package browsers

import (
	"context"
	"crypto/rand"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
)

// CutChannel carries to every gateway process on the database that a host's connection must end ("cut <workspace> <host>
// <request>"), and each process's word that it has ended it there ("done <workspace> <request> <instance>"). A host may be connected
// to any of them, and the one that is asked to pause or withdraw it doesn't know which.
const CutChannel = "browser_host_cut"

// AllOthers is CutEverywhere's word for every other gateway process.
const AllOthers = "*"

// CutWait is how long a cut waits for the word of the other gateway processes.
const CutWait = 5 * time.Second

// recheckEvery is how often a connection reads again whether its host is still let in. A process that missed a cut, or
// was cut off from the database at that moment, ends the connection by then.
const recheckEvery = 30 * time.Second

// CutEverywhere ends a host's connection on every gateway process on the database. The caller has recorded first that the
// host isn't let in any more, and raised the number of its connection, so nothing the connection says counts from then
// on. It returns the processes seen alive (Config.Instances) that didn't say within CutWait that the connection is gone
// there: on those it ends at their next check, within recheckEvery. AllOthers stands for all of them when the cut
// couldn't be sent.
func (s *Service) CutEverywhere(ctx context.Context, host string) (unreached []string) {
	s.Cut(host)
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
		return q.BrowserHostCutNotify(ctx, "cut", string(s.cfg.Workspace), host+" "+req)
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

// Heard handles what comes on CutChannel (store.Listen).
func (s *Service) Heard(payload string) {
	switch f := strings.SplitN(payload, " ", 4); {
	case len(f) == 4 && f[0] == "cut" && f[1] == string(s.cfg.Workspace):
		s.Cut(f[2])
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
