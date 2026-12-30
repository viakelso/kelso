package taint

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/trust"
)

// DefaultPermissionTTL is how long an author's looked-up permission is kept (PermissionCache) unless the gateway's
// --trust-permission-ttl setting says otherwise.
const DefaultPermissionTTL = 10 * time.Minute

// Permissions looks up whether an author may push to an item's container (a repository) (10 Source trust: trusted
// collaborators). *opruntime.Runtime implements it. On a call the lookup is the caller's own audited read of the
// connector's trust read op (AuthorPush); at watch intake, which screens for no principal, it is a read for the
// batch's watch source with the gateway as its actor (IntakeAuthorPush), so every subscriber of the batch gets the
// same answer. Any error leaves the author untrusted; core.PermissionCeilingError says the connection's ceiling
// leaves the read op out.
type Permissions interface {
	AuthorPush(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, container,
		author string) (bool, error)
	IntakeAuthorPush(ctx context.Context, wsp core.WorkspaceID, src core.IntakeSource, con core.ConnectionID, opID string,
		version int, container, author string) (bool, error)
}

// PermissionCache keeps Inner's answers for TTL, per workspace, connection, asker, container and author. The asker is
// the principal that asked (the lookup is its own read, decided by its policy and token: two agents of one person
// may differ, so one's answer never decides another's screening), or, at intake, the watch source's root with the
// gateway as actor, kept apart from that person's own calls. Only answers are kept: a failed lookup is asked again
// the next time, and is untrusted meanwhile. Expired entries are dropped as new ones are added, so the cache holds
// at most the authors looked up within one TTL.
type PermissionCache struct {
	Inner Permissions
	TTL   time.Duration // <= 0: DefaultPermissionTTL
	Clock core.Clock    // nil: the system clock
	// Log, when set, gets a warning when the connection's ceiling refuses a lookup (core.PermissionCeilingError), at
	// most once per workspace and connection per TTL: the owner's notice that collaborators count as untrusted.
	Log *slog.Logger

	mu     sync.Mutex
	m      map[permKey]permEntry
	pruned time.Time
	warned map[[2]string]time.Time
}

type permKey struct {
	wsp       core.WorkspaceID
	con       core.ConnectionID
	asker     core.PrincipalID
	intake    bool // asker is a watch source's root, asked with the gateway as actor
	container string
	author    string
}

type permEntry struct {
	push bool
	at   time.Time
}

var _ Permissions = (*PermissionCache)(nil)

// AuthorPush implements Permissions.
func (c *PermissionCache) AuthorPush(ctx context.Context, p core.Principal, con core.ConnectionID, opID string,
	version int, container, author string) (bool, error) {
	k := permKey{wsp: p.Workspace, con: con, asker: p.ID, container: strings.ToLower(container), author: strings.ToLower(author)}
	return c.cached(k, func() (bool, error) {
		return c.Inner.AuthorPush(ctx, p, con, opID, version, container, author)
	})
}

// IntakeAuthorPush implements Permissions.
func (c *PermissionCache) IntakeAuthorPush(ctx context.Context, wsp core.WorkspaceID, src core.IntakeSource,
	con core.ConnectionID, opID string, version int, container, author string) (bool, error) {
	k := permKey{wsp: wsp, con: con, asker: core.PrincipalID(src.Root), intake: true, container: strings.ToLower(container),
		author: strings.ToLower(author)}
	return c.cached(k, func() (bool, error) {
		return c.Inner.IntakeAuthorPush(ctx, wsp, src, con, opID, version, container, author)
	})
}

// cached answers k from the cache within the TTL, else asks and keeps the answer (never an error).
func (c *PermissionCache) cached(k permKey, ask func() (bool, error)) (bool, error) {
	if k.wsp == "" || k.asker == "" {
		return false, errors.New("permission lookup: no workspace or asker")
	}
	now, ttl := c.now(), c.ttl()
	c.mu.Lock()
	e, ok := c.m[k]
	c.mu.Unlock()
	if ok && now.Sub(e.at) < ttl {
		return e.push, nil
	}
	push, err := ask()
	if err != nil {
		c.warnCeiling(k, now, err)
		return false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[permKey]permEntry{}
	}
	if now.Sub(c.pruned) >= ttl {
		for k, e := range c.m {
			if now.Sub(e.at) >= ttl {
				delete(c.m, k)
			}
		}
		c.pruned = now
	}
	c.m[k] = permEntry{push: push, at: now}
	return push, nil
}

// warnCeiling logs a lookup the connection's ceiling refused, once per workspace and connection per TTL.
func (c *PermissionCache) warnCeiling(k permKey, now time.Time, err error) {
	var ce core.PermissionCeilingError
	if c.Log == nil || !errors.As(err, &ce) {
		return
	}
	wk := [2]string{string(k.wsp), string(k.con)}
	c.mu.Lock()
	last, seen := c.warned[wk]
	if seen && now.Sub(last) < c.ttl() {
		c.mu.Unlock()
		return
	}
	if c.warned == nil {
		c.warned = map[[2]string]time.Time{}
	}
	c.warned[wk] = now
	c.mu.Unlock()
	c.Log.Warn("collaborators count as untrusted: the connection's broker ceiling doesn't allow the author permission "+
		"read; allow it on the broker host", "workspace", string(k.wsp), "connection", string(k.con), "op", ce.Op)
}

func (c *PermissionCache) now() time.Time {
	if c.Clock != nil {
		return c.Clock.Now()
	}
	return time.Now()
}

func (c *PermissionCache) ttl() time.Duration {
	if c.TTL > 0 {
		return c.TTL
	}
	return DefaultPermissionTTL
}

// pushLookup looks up the permissions one result's authors need (Matcher.NeedsPush), each (container, author) once
// per result: for the caller on a call, for the watch source at intake (core.IntakeSource). With neither, or without
// a Permissions, there is no lookup, and those authors stay untrusted.
type pushLookup struct {
	f    *Filter
	ctx  context.Context
	conn screen.Connection
	op   screen.Op
	seen map[[2]string]bool
	// ceiling is the trust read op a lookup of this result was refused for by the connection's ceiling; "" when none.
	ceiling string
}

// settle sets a's AttrPush when m's verdict depends on it: "true" when the author may push to container, else
// "false" (a failed lookup included).
func (l *pushLookup) settle(m *trust.Matcher, a *trust.Author, container string) {
	if !m.NeedsPush(*a) {
		return
	}
	push := false
	k := [2]string{strings.ToLower(container), strings.ToLower(a.Value)}
	if v, ok := l.seen[k]; ok {
		push = v
	} else if l.f.Permissions != nil && container != "" {
		v, err := l.ask(container, a.Value)
		if ce := (core.PermissionCeilingError{}); errors.As(err, &ce) && l.ceiling == "" {
			l.ceiling = ce.Op
		}
		push = err == nil && v
		if l.seen == nil {
			l.seen = map[[2]string]bool{}
		}
		l.seen[k] = push
	}
	attrs := make(map[string]string, len(a.Attrs)+1)
	for k, v := range a.Attrs {
		attrs[k] = v
	}
	attrs[trust.AttrPush] = "false"
	if push {
		attrs[trust.AttrPush] = "true"
	}
	a.Attrs = attrs
}

// ask runs one lookup: the caller's own read on a call, the watch source's at intake.
func (l *pushLookup) ask(container, author string) (bool, error) {
	con := core.ConnectionID(l.conn.ID)
	if p, ok := core.PrincipalFrom(l.ctx); ok {
		return l.f.Permissions.AuthorPush(l.ctx, p, con, l.op.ID, l.op.Version, container, author)
	}
	if src, ok := core.IntakeSourceFrom(l.ctx); ok {
		return l.f.Permissions.IntakeAuthorPush(l.ctx, core.ScreeningFrom(l.ctx), src, con, l.op.ID, l.op.Version, container,
			author)
	}
	return false, errors.New("permission lookup: no principal or watch source")
}

// note is the screening note when the connection's ceiling refused a lookup: why collaborators count as untrusted
// and who can change it.
func (l *pushLookup) note() string {
	if l.ceiling == "" {
		return ""
	}
	return fmt.Sprintf(ceilingNote, l.ceiling)
}

// ceilingNote is the screening note of a result whose author permission lookups the connection's ceiling refused;
// %s is the trust read op.
const ceilingNote = "Collaborators' push access couldn't be looked up: the connection's broker ceiling doesn't allow " +
	"%s, so their text counts as untrusted. Allowing it is a change on the broker host."
