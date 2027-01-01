//go:build kelso_container

package testkit

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/browser/internal/containers"
	"viakelso.com/kelso/pkg/clock"
)

// RealBrowser runs the same worker core as FakeBrowser with the shipped Chromium and Neko containers.
func RealBrowser(t *testing.T, c clock.Clock, url string, client *http.Client, root string, site http.Handler) *Real {
	t.Helper()
	b := containers.NewSignInTrial(t, root, site)
	connect(t, c, url, client, b)
	return &Real{trial: b}
}

// Real exposes only setup and window-focus observations for the isolated container test.
type Real struct{ trial *containers.SignInTrial }

func (r *Real) Go(profile string)           { r.trial.Go(profile) }
func (r *Real) Focused(profile string) bool { return r.trial.Focused(profile) }
