// Package backend is what kelso-browserd needs from whatever runs its browsers (38 Browser machines and cloud
// providers). Every backend passes backendtest.
package backend

import (
	"context"
	"errors"
	"net"
	"time"
)

var (
	// ErrBusy says that the profile has a browser that isn't certainly gone, or is being deleted.
	ErrBusy = errors.New("backend: the profile is in use")
	// ErrEnded says that the browser's lease is over or that it was stopped.
	ErrEnded = errors.New("backend: the browser has ended")
	// ErrNoSandbox says that a sandbox was required and doesn't work here.
	ErrNoSandbox = errors.New("backend: Chromium's own sandbox doesn't work on this host")
)

// Backend runs browsers, at most one for each profile. Opening one ends every browser that it started before and that is
// still there: nothing continues after a restart of kelso-browserd.
type Backend interface {
	// Start returns when the browser answers. If it can't start, it returns after what it had started is gone, or when
	// ctx ends; the profile then stays busy until it is gone.
	Start(ctx context.Context, spec Spec) (Browser, error)
	// DeleteProfile deletes everything that is stored for a profile. One that has nothing is no error.
	DeleteProfile(ctx context.Context, profile string) error
	// DeleteAll deletes what is stored for every profile of this host, also for one that the host doesn't know any more,
	// and what is left of its browsers. No browser may run. It returns the profiles whose data it deleted, and an error
	// unless nothing is left.
	DeleteAll(ctx context.Context) ([]string, error)
	// Sandbox reports whether browsers run with Chromium's own sandbox. Without it, a page that breaks into Chromium has
	// only the walls around the whole browser before it.
	Sandbox() bool
	// AnyCharacter reports whether the browsers' screens take a key for any character, as often as it comes, and not only
	// for those of a US keyboard.
	AnyCharacter() bool
}

// Spec is one session.
type Spec struct {
	Profile string
	// Hosts are what the profile allows, as in egress.ParseRules. The browser reaches nothing else.
	Hosts []string
	// Until is the end of the lease on the clock of package deadline. The browser ends then without being asked, also
	// when this process hangs or is gone.
	Until time.Duration
}

// Browser is a running browser.
type Browser interface {
	// Move prolongs the lease. An earlier time than the present one changes nothing.
	Move(until time.Duration) error
	// Dial opens a connection to a door of the browser.
	Dial(ctx context.Context, door Door) (net.Conn, error)
	// Keeper is the name and password of the account at the View door that makes viewers and gives them control.
	Keeper() (name, password string)
	// Done is closed when the browser is certainly gone, whatever ended it.
	Done() <-chan struct{}
	// Saved reports a confirmed graceful profile write, only after Done. An end alone proves no save.
	Saved() bool
	// Stop cuts the browser's way out, lets it write its profile for a moment and ends it. It returns nil once the
	// browser is certainly gone. After an error the end goes on: Done tells when it is over.
	Stop(ctx context.Context) error
}

// Door is something of a browser that kelso-browserd talks to.
type Door string

const (
	// CDP is the browser's debugging port. Whoever reaches it controls the browser.
	CDP Door = "cdp"
	// View is Neko's HTTP server: accounts, control and the signals of the viewers.
	View Door = "view"
	// Picture is Neko's WebRTC port, for picture, sound and input.
	Picture Door = "picture"
	// Files is the server of package transfer, for the session's transfer folder.
	Files Door = "files"
)
