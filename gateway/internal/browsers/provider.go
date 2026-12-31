package browsers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// Provider is a service that runs browsers, reached through the connection that holds its key. An implementation repeats
// nothing by itself and gives up when ctx ends. Its errors never quote an answer.
type Provider interface {
	// Account is the project or account that the connection's key opens, as the provider says it. It fails if the profile
	// isn't there. by is whoever connects the profile.
	Account(ctx context.Context, wsp core.WorkspaceID, provider core.ConnectionID, by core.PrincipalID, profile string) (string, error)
	// Start asks for a browser, once. After ErrNotSent and ErrRefused there is none and there won't be one. After any other
	// error nobody knows.
	Start(ctx context.Context, r Run, s Start) (Browser, error)
	// Find lists the running browsers with the namespace, or only the one with r.ID if there is one. A list that may be
	// incomplete is an error.
	Find(ctx context.Context, r Run) ([]Browser, error)
	// Status says what has become of the browser r.External.
	Status(ctx context.Context, r Run) (Status, error)
	// End asks for the end of the browser r.External, and of nothing else. That it was asked for doesn't mean that it has ended.
	End(ctx context.Context, r Run) error
	// Address is where the agent's tool connects to. It is a secret: whoever has it is the agent.
	Address(ctx context.Context, r Run) (string, error)
	// KeepsMark says whether Find names the attempt that each browser was started for. Without that a lost browser can't be told
	// from somebody else's, so none is searched for, and it can only be ended at the provider.
	KeepsMark() bool
	// Longest is the latest that the provider reliably ends a browser by itself, 0 if it doesn't.
	Longest() time.Duration
	// StartsWithin is the latest that the provider still begins a start after it was sent, 0 if nobody can rely on one. Only
	// with this and Longest a start without an answer is ever certainly over.
	StartsWithin() time.Duration
}

var (
	// ErrNotSent means that the request never left, because the broker isn't there for example. A later one may work.
	ErrNotSent = errors.New("browsers: the start wasn't sent")
	// ErrRefused is the provider's clear no.
	ErrRefused = errors.New("browsers: the provider refused the start")
)

// Run is what a provider is asked about. All of it comes from the stored record.
type Run struct {
	Workspace core.WorkspaceID
	Provider  core.ConnectionID
	Namespace string
	ID        string // the mark of the attempt
	Root      core.PrincipalID
	Session   string
	External  string // the provider's id of the browser
	Reason    string // why it ends
	// Sent is when the attempt was stored. A start may not leave later than callTime after it, by the time of day.
	Sent time.Time
	// Ended is when it was seen to have ended. A provider that doesn't report when a profile is saved counts from here.
	Ended time.Time
}

// Status is what a provider says about a browser. The zero value is no clear answer.
type Status int

// A profile can be used again only once it is saved, which some providers do after the browser is gone.
const (
	StatusUnknown Status = iota
	StatusRuns
	StatusEnded
	StatusSaved
)

// Start is what a browser is started with.
type Start struct {
	Profile string        // the provider's id
	Limit   time.Duration // after which the provider ends it by itself, 0 for none
}

// Browser is a running browser as the provider lists it.
type Browser struct {
	ID, Namespace, Run, Profile string // Run is the mark of the attempt
	Started                     time.Time
}

// namespaceOf marks everything this workspace starts at a provider. It is computed, so that a gateway restored from any
// backup finds its browsers again.
func namespaceOf(wsp core.WorkspaceID) string {
	h := sha256.Sum256([]byte("kelso browser namespace v1\x00" + string(wsp)))
	return "kelso-" + hex.EncodeToString(h[:16])
}
