// Package backendtest has the tests that every backend must pass (38 Browser machines and cloud providers).
package backendtest

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/deadline"
)

// Setup is one backend to test.
type Setup struct {
	// Open opens the backend. Opening it again is a restart of kelso-browserd: the one before isn't used any more.
	Open func(t *testing.T) backend.Backend
	// Site is a web server, as host:port. Connect makes sure that a browser that may reach it can.
	Site    string
	Connect func(t *testing.T, b backend.Browser)
}

const (
	lease = 40 * time.Second // enough for a start on a busy machine
	slack = 15 * time.Second // from the end of a lease until the browser is known to be gone
)

type suite struct {
	Setup
	b backend.Backend
}

// Run runs all tests.
func Run(t *testing.T, setup Setup) {
	s := &suite{Setup: setup, b: setup.Open(t)}
	t.Run("Refuses", s.refuses)
	t.Run("EndsWithTheLease", s.endsWithTheLease)
	t.Run("MoveAndStop", s.moveAndStop)
	t.Run("Profile", s.profile)
	t.Run("Files", s.files)
	t.Run("DeleteAll", s.deleteAll)
	t.Run("Restart", s.restart) // last: it replaces the backend
}

func (s *suite) start(t *testing.T, profile string, hosts ...string) backend.Browser {
	t.Helper()
	b, err := s.b.Start(t.Context(), backend.Spec{Profile: profile, Hosts: hosts, Until: deadline.Now() + lease})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, b) })
	s.Connect(t, b)
	return b
}

func stop(t *testing.T, b backend.Browser) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := b.Stop(ctx); err != nil {
		t.Error(err)
	}
	if !over(b, 0) {
		t.Error("Stop returned before the browser was gone")
	}
}

func over(b backend.Browser, within time.Duration) bool {
	select {
	case <-b.Done():
		return true
	default:
	}
	select {
	case <-b.Done():
		return true
	case <-time.After(within):
		return false
	}
}

func open(t *testing.T, b backend.Browser) *Page {
	t.Helper()
	return Open(t, func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.CDP) })
}

// gone checks that nothing of an ended browser answers any more.
func gone(t *testing.T, b backend.Browser, p *Page) {
	t.Helper()
	if _, err := p.call("Browser.getVersion", nil); err == nil {
		t.Error("a connection from before the end still reaches the browser")
	}
	for _, door := range []backend.Door{backend.CDP, backend.View, backend.Picture, backend.Files} {
		if c, err := b.Dial(t.Context(), door); !errors.Is(err, backend.ErrEnded) {
			t.Errorf("the door %s after the end: %v, %v", door, c, err)
		}
	}
	if err := b.Move(deadline.Now() + lease); !errors.Is(err, backend.ErrEnded) {
		t.Errorf("a renewal after the end: %v", err)
	}
}

// A start that is refused leaves the profile free, and a browser that has no host allowed reaches none.
func (s *suite) refuses(t *testing.T) {
	for name, spec := range map[string]backend.Spec{
		"a lease that is over":     {Profile: "p1", Until: deadline.Now() - time.Second},
		"a lease that is too long": {Profile: "p1", Until: deadline.Now() + deadline.Max + time.Minute},
		"a host that isn't one":    {Profile: "p1", Hosts: []string{"not a host"}, Until: deadline.Now() + lease},
		"no profile":               {Until: deadline.Now() + lease},
		"a path for a profile":     {Profile: "../p1", Until: deadline.Now() + lease},
		"an option for a profile":  {Profile: "p1,readonly", Until: deadline.Now() + lease},
	} {
		if b, err := s.b.Start(t.Context(), spec); err == nil {
			t.Errorf("started with %s", name)
			stop(t, b)
		}
	}
	b := s.start(t, "p1")
	if open(t, b).Go("http://" + s.Site + "/") {
		t.Error("a browser without allowed hosts reaches one")
	}
}

func (s *suite) endsWithTheLease(t *testing.T) {
	until := deadline.Now() + lease
	b, err := s.b.Start(t.Context(), backend.Spec{Profile: "p1", Hosts: []string{s.Site}, Until: until})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, b) })
	s.Connect(t, b)
	p := open(t, b)
	if !p.Go("http://" + s.Site + "/") {
		t.Error("the browser doesn't reach the allowed host")
	}
	if _, err := s.b.Start(t.Context(), backend.Spec{Profile: "p1", Until: deadline.Now() + lease}); !errors.Is(err, backend.ErrBusy) {
		t.Errorf("a second browser for the profile: %v", err)
	}
	if err := s.b.DeleteProfile(t.Context(), "p1"); !errors.Is(err, backend.ErrBusy) {
		t.Errorf("deleting the profile under the browser: %v", err)
	}
	if err := b.Move(deadline.Now() + time.Second); err != nil {
		t.Error(err)
	}
	if over(b, until-deadline.Now()-time.Second) {
		t.Error("the browser ended before its lease")
	}
	if !over(b, time.Second+slack) {
		t.Fatal("the browser outlived its lease")
	}
	gone(t, b, p)
}

func (s *suite) moveAndStop(t *testing.T) {
	first := deadline.Now() + lease
	b := s.start(t, "p1", s.Site)
	p := open(t, b)
	if err := b.Move(deadline.Now() + deadline.Max + time.Minute); err == nil {
		t.Error("a renewal beyond the longest lease was taken")
	}
	if err := b.Move(first + lease); err != nil {
		t.Fatal(err)
	}
	if over(b, first-deadline.Now()+5*time.Second) {
		t.Fatal("the browser ended although its lease was prolonged")
	}
	if !p.Go("http://" + s.Site + "/") {
		t.Error("the way out ended although the lease was prolonged")
	}
	stop(t, b)
	if deadline.Now() > first+lease-time.Second {
		t.Error("the end came with the lease, not with Stop")
	}
	gone(t, b, p)
	stop(t, b) // again
}

// What a person signs in to is there in the next session, also when they end this one right after it. It is there for no
// other profile, and not after it was deleted.
func (s *suite) profile(t *testing.T) {
	signedIn := func(t *testing.T, profile, sign string) (in bool) {
		b := s.start(t, profile, s.Site)
		p := open(t, b)
		if !p.Go("http://" + s.Site + "/") {
			t.Fatal("no way to the site")
		}
		if p.JS(&in, "document.cookie.includes('in=yes')"); sign != "" {
			p.JS(nil, "%s", sign)
		}
		stop(t, b)
		if !b.Saved() {
			t.Error("profile write was not confirmed after a graceful stop")
		}
		return in
	}
	for _, step := range []struct {
		profile, sign string
		want          bool
	}{
		{"p2", "document.cookie = 'in=yes; max-age=3600'", false},
		{"p2", "", true},
		{"p3", "", false},
	} {
		if got := signedIn(t, step.profile, step.sign); got != step.want {
			t.Errorf("profile %s, signed in: %v", step.profile, got)
		}
	}
	for range 2 { // the second time there is nothing to delete
		if err := s.b.DeleteProfile(t.Context(), "p2"); err != nil {
			t.Error(err)
		}
	}
	if signedIn(t, "p2", "") {
		t.Error("signed in after the profile was deleted")
	}
}

// deleteAll is the end of a workspace: nothing while a browser runs, then every profile's data, and the second time
// nothing is left.
func (s *suite) deleteAll(t *testing.T) {
	b := s.start(t, "p4", s.Site)
	p := open(t, b)
	if !p.Go("http://" + s.Site + "/") {
		t.Fatal("no way to the site")
	}
	p.JS(nil, "document.cookie = 'in=yes; max-age=3600'")
	if _, err := s.b.DeleteAll(t.Context()); err == nil {
		t.Error("deleted while a browser runs")
	}
	stop(t, b)
	if gone, err := s.b.DeleteAll(t.Context()); err != nil || !slices.Contains(gone, "p4") {
		t.Errorf("deleted %v: %v", gone, err)
	}
	if gone, err := s.b.DeleteAll(t.Context()); err != nil || len(gone) != 0 {
		t.Errorf("deleted again %v: %v", gone, err)
	}
	b = s.start(t, "p4", s.Site)
	p = open(t, b)
	if !p.Go("http://" + s.Site + "/") {
		t.Fatal("no way to the site")
	}
	var in bool
	if p.JS(&in, "document.cookie.includes('in=yes')"); in {
		t.Error("signed in after every profile was deleted")
	}
	stop(t, b)
}

func (s *suite) restart(t *testing.T) {
	old := s.start(t, "p1", s.Site)
	p := open(t, old)
	s.b = s.Open(t)
	if _, err := p.call("Browser.getVersion", nil); err == nil {
		t.Error("a browser from before the restart still runs")
	}
	if !over(old, slack) {
		t.Error("the old browser isn't reported as gone")
	}
	s.start(t, "p1", s.Site)
}
