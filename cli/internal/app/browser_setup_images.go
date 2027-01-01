package app

import (
	"context"
	"fmt"
	"path/filepath"
	"time"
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
	inv.note("Building the images from %s; the first time takes some minutes.", images.source)
	day := inv.env.Now().UTC().Format(time.DateOnly)
	for _, target := range []struct{ stage, tag string }{{"browser", images.browser}, {"worker", images.worker}} {
		// The default builder loads into this Docker; another may build elsewhere and load nothing here.
		if _, err := m.docker(ctx, nil, "buildx", "build", "--builder", "default", "--load", "--quiet", "--build-arg", "DAY="+day,
			"-f", filepath.Join(images.source, "browser", "image", "Dockerfile"), "--target", target.stage, "-t", target.tag, images.source); err != nil {
			return fmt.Errorf("the image %s: %w", target.tag, err)
		}
	}
	return nil
}
