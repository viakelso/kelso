package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/termout"
)

// browserSetupImages is the selection shared by enrolment helpers and the running worker.
// A release can supply verified digest references here; source builds use local names.
type browserSetupImages struct {
	source          string
	browser, worker string
}

func (inv *invocation) browserImages() (browserSetupImages, error) {
	source, err := inv.browserSource()
	return browserSetupImages{source: source, browser: browserImage, worker: workerImage}, err
}

func (images browserSetupImages) prepare(ctx context.Context, inv *invocation, m machine) error {
	inv.note("Building 2 images from %s; the first time takes some minutes.", images.source)
	for i, target := range []struct{ stage, tag string }{{"browser", images.browser}, {"worker", images.worker}} {
		err := inv.timed(fmt.Sprintf("Image %d of 2, %s", i+1, target.tag), termout.IsTerminal(inv.env.Stderr), func() int { return termout.Width(inv.env.Stderr) }, func() error {
			// The default builder loads into this Docker; another may build elsewhere and load nothing here.
			_, err := m.docker(ctx, nil, "buildx", "build", "--builder", "default", "--load", "--quiet",
				"-f", filepath.Join(images.source, "browser", "image", "Dockerfile"), "--target", target.stage, "-t", target.tag, images.source)
			return err
		})
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return buildFailed(target.stage, target.tag, err)
		}
	}
	return nil
}

// progressTick is how often a terminal shows the time passed.
var progressTick = time.Second

// timed says what runs and how long it took. A terminal (live) shows the time passed meanwhile, on one line that it writes
// over and that stays inside its width; a log gets a line at the start and one at the end.
func (inv *invocation) timed(what string, live bool, width func() int, run func() error) error {
	started := inv.env.Now()
	passed := func() string { return inv.env.Now().Sub(started).Round(time.Second).String() }
	if !live {
		inv.note("%s: building.", what)
		err := run()
		if err == nil {
			inv.note("%s: built in %s.", what, passed())
		}
		return err
	}
	before := 0
	line := func(s string) {
		room := cmp.Or(width(), 80) - 1 // some terminals wrap once the last column is written
		text := what + ": " + s
		if len(text) > room {
			text = s // the time passed matters more than the image's name, which a log or the next line has
		}
		text = text[:min(len(text), max(room, 0))]
		// Spaces write over the rest of a longer line.
		_, _ = fmt.Fprintf(inv.env.Stderr, "\r%-*s", min(before, max(room, 0)), text)
		before = len(text)
	}
	line("building")
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(progressTick)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				line("building, " + passed())
			case <-stop:
				return
			}
		}
	}()
	err := run()
	close(stop)
	<-stopped // nothing else may write into the line
	if err == nil {
		line("built in " + passed() + ".")
	} else {
		line("stopped after " + passed() + ".")
	}
	_, _ = io.WriteString(inv.env.Stderr, "\n")
	return err
}

// buildReasons are the causes that a person can do something about, by what Docker says of them, most telling first.
var buildReasons = []struct {
	said      *regexp.Regexp
	why, hint string
}{
	{regexp.MustCompile(`(?i)no space left on device|disk quota exceeded`),
		"the disk that Docker uses is full", "free some space (docker system df shows what Docker holds), then run kelso browser setup again"},
	{regexp.MustCompile(`(?i)cannot allocate memory|out of memory|signal: killed|exit code: 137`),
		"it was stopped, most likely because the machine ran out of memory", "free some memory, then run kelso browser setup again"},
	{regexp.MustCompile(`(?i)toomanyrequests|too many requests|rate limit`),
		"the image registry takes no more downloads from this address for now", "wait a while, or sign in to the registry with docker login, then run kelso browser setup again"},
	{regexp.MustCompile(`(?i)no such host|name resolution|could not resolve|i/o timeout|TLS handshake timeout|connection timed out|connection refused|connection reset|network is unreachable|failed to fetch`),
		"a download failed", "check this machine's internet connection, its DNS and its proxy, then run kelso browser setup again"},
	{regexp.MustCompile(`(?i)error reading from server|failed to receive status|closing transport|cannot connect to the docker daemon|is the docker daemon running`),
		"Docker's builder ended or lost its connection during the build", "check that Docker still runs and that the machine has free memory and disk space, then run kelso browser setup again"},
}

// buildStep is the step of the Dockerfile that failed, as BuildKit numbers it.
var buildStep = regexp.MustCompile(`(?m)^ ?> \[((?:[a-z][a-z0-9-]{0,30} )?[0-9]{1,3}/[0-9]{1,3})\]`)

// buildFailed says why an image wasn't built, in kelso's own words. What Docker said isn't shown: it can hold this
// machine's paths, and a proxy's address with its password.
func buildFailed(stage, image string, err error) error {
	said, why, hint := err.Error(), "", ""
	var failure *dockerError
	if errors.As(err, &failure) {
		said = failure.said
	}
	for _, r := range buildReasons {
		if r.said.MatchString(said) {
			why, hint = r.why, r.hint
			break
		}
	}
	msg := "the image " + image + " wasn't built"
	if why != "" {
		msg += ": " + why
	}
	var at []string
	if step := buildStep.FindStringSubmatch(said); step != nil {
		at = append(at, "step "+step[1])
	}
	if code := exitCode(err); code > 0 {
		at = append(at, fmt.Sprintf("docker's exit code %d", code))
	}
	if len(at) != 0 {
		msg += " (" + strings.Join(at, ", ") + ")"
	}
	return clierr.New("image_build_failed", clierr.ExitOther, msg, cmp.Or(hint, "run kelso browser setup again")+
		". What is built already is kept. To see what Docker says, run in the checkout of kelso: docker buildx build --builder default --target "+
		stage+" -f browser/image/Dockerfile .")
}
