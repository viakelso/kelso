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
	// isn't there.
	Account(ctx context.Context, wsp core.WorkspaceID, provider core.ConnectionID, profile string) (string, error)
	// Start asks for a browser, once. After ErrNotSent and ErrRefused there is none and there won't be one. After any other
	// error nobody knows.
	Start(ctx context.Context, r Run, s Start) (Browser, error)
	// Find lists the running browsers with the namespace, or only the one with r's id if it has one. A list that may be
	// incomplete is an error.
	Find(ctx context.Context, r Run) ([]Browser, error)
	// Longest is the latest that the provider ends a browser by itself, 0 if it never does.
	Longest() time.Duration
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
}

// Start is what a browser is started with.
type Start struct {
	Profile string        // the provider's id
	Limit   time.Duration // after which the provider ends it by itself, 0 for none
}

// Browser is a running browser as the provider lists it.
type Browser struct {
	ID, Namespace, Run, Profile string
	Started                     time.Time
}

// namespaceOf marks everything this workspace starts at a provider. It is computed, so that a gateway restored from any
// backup finds its browsers again.
func namespaceOf(wsp core.WorkspaceID) string {
	h := sha256.Sum256([]byte("kelso browser namespace v1\x00" + string(wsp)))
	return "kelso-" + hex.EncodeToString(h[:16])
}
