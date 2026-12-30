package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/notify"
)

// notifyTuning overrides the notification dispatcher's client and timing; only tests set it (no flag).
type notifyTuning struct {
	client                       *http.Client
	telegramAPI                  string
	clock                        core.Clock // nil: the gateway's
	coalesce, minInterval, every time.Duration
}

// wakingSink passes every event on and wakes the notification dispatcher when an approval's lifecycle moved
// (ADR-0054 §4), so a new request is noticed at once in this instance; other instances find it at their next look.
type wakingSink struct {
	core.EventSink
	wake func()
}

func (s wakingSink) System(ctx context.Context, wsp core.WorkspaceID, aud core.Audience, typ, subject string, data map[string]any) error {
	err := s.EventSink.System(ctx, wsp, aud, typ, subject, data)
	if strings.HasPrefix(typ, "approval.") && s.wake != nil {
		s.wake()
	}
	return err
}

// notifier returns the open notifier: the guarded client (public addresses, and the hosts the operator allowed with
// --notify-private-hosts), or the test's.
func (f serveFlags) notifier() notify.Notifier {
	c := f.notifyTune.client
	if c == nil {
		c = notify.GuardedClient(f.notifyPrivate)
	}
	return &notify.Channels{Client: c, TelegramAPI: f.notifyTune.telegramAPI}
}

// stepUpDetails adds, to next's, the destination a stepped-up PUT /v1/me/notifications puts in use: its kind and
// hint, read from the staged row the request names, since the request carries only the id (ADR-0054 §7). svc is
// read late: the notification service is made after authn.
func stepUpDetails(next func(context.Context, core.Principal, core.StepUpRequest) ([]string, error), svc func() *notify.Service) func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
	return func(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
		if req.Method+" "+req.Route != "PUT /v1/me/notifications" {
			return next(ctx, p, req)
		}
		var b struct {
			Destination string `json:"destination"`
		}
		if json.Unmarshal(req.Body, &b) != nil || b.Destination == "" || svc() == nil {
			return nil, nil
		}
		kind, hint, ok, err := svc().StagedHint(ctx, p.Workspace, core.UserID(p.ID), b.Destination)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, kelso.New(problem.InvalidInput, "the staged destination is unknown, used or expired; enter it again")
		}
		return []string{"New destination: " + hint + " (" + kind + ")"}, nil
	}
}
