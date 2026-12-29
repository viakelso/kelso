package httpapi

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/notify"
)

// Notifications keeps the users' approval notification settings (ADR-0054). *notify.Service implements it.
type Notifications interface {
	Get(ctx context.Context, wsp core.WorkspaceID, u core.UserID) (notify.Settings, bool, error)
	Put(ctx context.Context, wsp core.WorkspaceID, u core.UserID, by core.PrincipalID, up notify.Update) (notify.Settings, string, error)
	Delete(ctx context.Context, wsp core.WorkspaceID, u core.UserID, by core.PrincipalID) error
	Test(ctx context.Context, wsp core.WorkspaceID, u core.UserID) error
	Stage(ctx context.Context, wsp core.WorkspaceID, u core.UserID, d notify.Destination) (notify.Staged, error)
}

// notifyUser is the user whose settings p may manage: a web session's user, or the user at the top level of one
// of their devices (kelso login --admin), as for signed-in devices. Agents, apps and ordinary device tokens may not.
func notifyUser(p core.Principal) (core.UserID, error) {
	if ids.Check(ids.PrefixUser, string(p.ID)) != nil || p.Kind != ids.KindUser || len(p.Chain.IDs) != 1 ||
		p.Chain.IDs[0] != p.ID || p.App != "" {
		return "", kelso.New(problem.InsufficientScope, "notifications are set from the web admin or after kelso login --admin")
	}
	switch {
	case p.WebSession != "" && p.Family == "":
	case p.Family != "" && p.Level == core.LevelTop:
	default:
		return "", kelso.New(problem.InsufficientScope, "notifications are set from the web admin or after kelso login --admin")
	}
	return core.UserID(p.ID), nil
}

func (s *Server) notifyCaller(ctx context.Context) (core.Principal, core.UserID, error) {
	if s.cfg.Notifications == nil {
		return core.Principal{}, "", unavailable("notifications")
	}
	p, err := principal(ctx)
	if err != nil {
		return core.Principal{}, "", err
	}
	u, err := notifyUser(p)
	return p, u, err
}

func genNotificationSettings(st notify.Settings, ok bool) gen.NotificationSettings {
	if !ok {
		return gen.NotificationSettings{Configured: false}
	}
	kind := gen.NotificationSettingsKind(st.Kind)
	detail := gen.NotificationSettingsDetail(st.Detail)
	rem := st.Reminder.String()
	return gen.NotificationSettings{Configured: true, Kind: &kind, Hint: &st.Hint, Enabled: &st.Enabled,
		Detail: &detail, Reminder: &rem, FollowUp: &st.FollowUp, LastSentAt: st.LastSentAt, LastTestAt: st.LastTestAt,
		LastOkAt:  st.LastOKAt,
		LastError: &st.LastError, Failures: &st.Failures, Failing: &st.Failing}
}

// GetNotificationSettings shows the caller's settings without the destination.
func (s *Server) GetNotificationSettings(ctx context.Context, _ gen.GetNotificationSettingsRequestObject) (gen.GetNotificationSettingsResponseObject, error) {
	p, u, err := s.notifyCaller(ctx)
	if err != nil {
		return nil, err
	}
	st, ok, err := s.cfg.Notifications.Get(ctx, p.Workspace, u)
	if err != nil {
		return nil, err
	}
	return gen.GetNotificationSettings200JSONResponse(genNotificationSettings(st, ok)), nil
}

// notifyUpdate reads the request into an Update and checks it, before the step-up is spent on it.
func notifyUpdate(b *gen.NotificationSettingsUpdate) (notify.Update, error) {
	up := notify.Update{Enabled: b.Enabled, FollowUp: b.FollowUp}
	if b.Destination != nil {
		if ids.Check(ids.PrefixNotifyDest, *b.Destination) != nil {
			return up, kelso.New(problem.InvalidInput, "destination is the id a staged destination got (nds_…)")
		}
		up.Staged = *b.Destination
	}
	if b.Detail != nil {
		d := string(*b.Detail)
		up.Detail = &d
	}
	if b.Reminder != nil {
		r, err := time.ParseDuration(*b.Reminder)
		if err != nil {
			return up, kelso.New(problem.InvalidInput, "reminder must be a duration such as 30m, or 0s")
		}
		up.Reminder = &r
	}
	return up, nil
}

// notifyDestination reads a destination to stage.
func notifyDestination(b *gen.NotificationDestination) notify.Destination {
	d := notify.Destination{Kind: string(b.Kind)}
	if t := b.Telegram; t != nil {
		d.Telegram = &notify.Telegram{BotToken: t.BotToken, ChatID: t.ChatId}
	}
	if t := b.Ntfy; t != nil {
		d.Ntfy = &notify.Ntfy{Topic: t.Topic}
		if t.Server != nil {
			d.Ntfy.Server = *t.Server
		}
		if t.Token != nil {
			d.Ntfy.Token = *t.Token
		}
	}
	if t := b.Webhook; t != nil {
		d.Webhook = &notify.Webhook{URL: t.Url}
		if t.Secret != nil {
			d.Webhook.Secret = *t.Secret
		}
	}
	return d
}

// StageNotificationDestination seals a destination for the caller, inert until a stepped-up PUT names its id. The
// secret goes here rather than in the PUT because a step-up keeps the request it approves in the clear (ADR-0054 §7).
func (s *Server) StageNotificationDestination(ctx context.Context, req gen.StageNotificationDestinationRequestObject) (gen.StageNotificationDestinationResponseObject, error) {
	p, u, err := s.notifyCaller(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	sg, err := s.cfg.Notifications.Stage(ctx, p.Workspace, u, notifyDestination(b))
	if err != nil {
		return nil, err
	}
	out := gen.StagedNotificationDestination{Id: sg.ID, Kind: gen.StagedNotificationDestinationKind(sg.Kind),
		Hint: sg.Hint, ExpiresAt: sg.ExpiresAt}
	if sg.WebhookSecret != "" {
		out.WebhookSecret = &sg.WebhookSecret
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.StageNotificationDestination201JSONResponse(out), nil
}

// PutNotificationSettings changes the caller's settings (step-up: a new destination is a new data flow; 04). It
// carries no secret: a new destination is named by its staged id.
func (s *Server) PutNotificationSettings(ctx context.Context, req gen.PutNotificationSettingsRequestObject) (gen.PutNotificationSettingsResponseObject, error) {
	p, u, err := s.notifyCaller(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	up, err := notifyUpdate(b)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	st, _, err := s.cfg.Notifications.Put(ctx, p.Workspace, u, p.ID, up)
	if err != nil {
		return nil, err
	}
	return gen.PutNotificationSettings200JSONResponse(genNotificationSettings(st, true)), nil
}

// DeleteNotificationSettings turns notifications off and forgets the destination (narrowing: the session suffices).
func (s *Server) DeleteNotificationSettings(ctx context.Context, _ gen.DeleteNotificationSettingsRequestObject) (gen.DeleteNotificationSettingsResponseObject, error) {
	p, u, err := s.notifyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Notifications.Delete(ctx, p.Workspace, u, p.ID); err != nil {
		return nil, err
	}
	return gen.DeleteNotificationSettings204Response{}, nil
}

// TestNotification sends a test notification now.
func (s *Server) TestNotification(ctx context.Context, _ gen.TestNotificationRequestObject) (gen.TestNotificationResponseObject, error) {
	p, u, err := s.notifyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Notifications.Test(ctx, p.Workspace, u); err != nil {
		return nil, err
	}
	return gen.TestNotification204Response{}, nil
}
