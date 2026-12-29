package core

import (
	"context"
	"time"
)

// ---------------------------------------------------------------------------------------------------------------
// Web sessions (gateway/internal/authn)
// ---------------------------------------------------------------------------------------------------------------

// WebSessionState is a web session as packages other than authn may check it: web sessions are identity-side rows
// (account_sessions and their session_grants, 29 Web sessions and the switcher), which kelso_app can't read.
type WebSessionState struct {
	// User is the membership the session acts as in the workspace, through the two-sided membership check; empty
	// when the account is no active member there any more.
	User UserID
	// DPoPJKT is the thumbprint of the key the session is bound to (22 Authentication to the API); empty when unbound.
	DPoPJKT string
	// Ended reports a session signed out, revoked, or whose grant for the workspace ended or expired.
	Ended bool
	// IdleExpiresAt and ExpiresAt are the session's idle and absolute expiry.
	IdleExpiresAt time.Time
	ExpiresAt     time.Time
}

// Live reports whether the session may still act at now: not ended, inside both expiries, and a member.
func (s WebSessionState) Live(now time.Time) bool {
	return !s.Ended && s.User != "" && now.Before(s.IdleExpiresAt) && now.Before(s.ExpiresAt)
}

// WebSessions reads web sessions for the packages that check one recorded earlier (an approval's requester, setup
// mode's opener, a file handle's DPoP key). Implemented by authn.Service.
type WebSessions interface {
	// WebSession returns the session's state for workspace wsp: not_found when no session has the id or it holds no
	// grant for wsp.
	WebSession(ctx context.Context, wsp WorkspaceID, id string) (WebSessionState, error)
}
