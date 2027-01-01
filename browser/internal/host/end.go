package host

import (
	"context"
	"errors"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// endWait, a variable for tests, is how long the end of a workspace waits for its browsers to be gone. A browser writes its profile before it
// ends (containers.Config.WriteTime), and Docker takes its time to remove what is left.
var endWait = 2 * time.Minute

// deleteProfiles carries out DeleteProfiles (38 The end of a workspace): every browser ends, then the data of every
// profile, also of one that the memory doesn't know, their wanted states and the journal go. Nothing starts meanwhile. It
// answers only when it is done, and names what is left. One order at a time; another one does it all again.
func (h *Host) deleteProfiles(d *v1.DeleteProfiles) {
	h.ending.Lock()
	defer h.ending.Unlock()
	h.mu.Lock()
	h.closing++
	for _, p := range h.profiles {
		if p.run != nil && !p.run.over || p.next != nil {
			h.lose(p, v1.Failure_FAILURE_GONE)
		}
	}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.closing--
		h.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(h.ctx, endWait)
	defer cancel()
	answer := &v1.ProfilesDeleted{RequestId: d.GetRequestId()}
	fail := func(part v1.ProfilesDeleted_Part, err error) {
		h.cfg.Log.Error("the end of the workspace: something is left", "part", part.String(), "error", err)
		answer.Failed = append(answer.Failed, part)
	}
	if err := h.gone(ctx); err != nil {
		fail(v1.ProfilesDeleted_PART_BROWSER, err)
	} else {
		went := map[string]bool{}
		for _, id := range h.cfg.Memory.Profiles() {
			went[id] = true
		}
		data, err := h.cfg.Backend.DeleteAll(ctx)
		for _, id := range data {
			went[id] = true
		}
		if err != nil {
			fail(v1.ProfilesDeleted_PART_DATA, err)
		}
		if err := h.kept(h.cfg.Memory.Forget()); err != nil {
			fail(v1.ProfilesDeleted_PART_RECORD, err)
		} else {
			h.mu.Lock()
			for id, p := range h.profiles {
				if p.run == nil && p.next == nil {
					delete(h.profiles, id)
				}
			}
			h.held = nil
			h.mu.Unlock()
		}
		if err := h.cfg.Journal.Delete(); err != nil {
			fail(v1.ProfilesDeleted_PART_JOURNAL, err)
		}
		answer.Profiles = uint32(len(went)) //nolint:gosec // at most the memory's limit and the volumes of one machine
	}
	if len(answer.Failed) == 0 {
		// The one line that stays: nothing in it names a site, a person or a session.
		h.cfg.Log.Info("the profiles of a workspace are deleted", "workspace", d.GetWorkspaceId(), "deletion", d.GetDeletion(),
			"profiles", answer.Profiles)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_ProfilesDeleted{ProfilesDeleted: answer}})
}

// gone returns once no browser is left, or an error when ctx ends before.
func (h *Host) gone(ctx context.Context) error {
	for {
		h.mu.Lock()
		n := h.running()
		h.mu.Unlock()
		if n == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("a browser doesn't end"), ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
