package streams_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// plainOutbound runs calls only.
type plainOutbound struct{}

func (plainOutbound) Do(context.Context, verify.Call) (*verify.Response, error) {
	return &verify.Response{Status: 200}, nil
}

// fileOutbound also runs file steps.
type fileOutbound struct {
	plainOutbound
	downloads, uploads int
}

func (f *fileOutbound) Download(context.Context, verify.FileCall) (*verify.FileResponse, error) {
	f.downloads++
	return &verify.FileResponse{}, nil
}

func (f *fileOutbound) Upload(context.Context, verify.UploadCall) (*verify.Response, error) {
	f.uploads++
	return &verify.Response{Status: 200}, nil
}

// The executor's outbound is the guard: file steps go through it to the broker's outbound. Before, the guard ran
// calls only, so every download and upload step on a real broker failed with upstream_error.
func TestGuardRunsFileSteps(t *testing.T) {
	next := &fileOutbound{}
	var out verify.Outbound = streams.NewGuard(next)
	fo, ok := out.(verify.FileOutbound)
	if !ok {
		t.Fatal("the guard runs no downloads")
	}
	uo, ok := out.(verify.UploadOutbound)
	if !ok {
		t.Fatal("the guard runs no uploads")
	}
	if _, err := fo.Download(context.Background(), verify.FileCall{}); err != nil || next.downloads != 1 {
		t.Fatalf("download: %v, %d", err, next.downloads)
	}
	if _, err := uo.Upload(context.Background(), verify.UploadCall{}); err != nil || next.uploads != 1 {
		t.Fatalf("upload: %v, %d", err, next.uploads)
	}

	// An outbound without file steps fails them before sending.
	g := streams.NewGuard(plainOutbound{})
	_, err := g.Upload(context.Background(), verify.UploadCall{})
	var oe *verify.OutboundError
	if !errors.As(err, &oe) || oe.Code != grant.RefusalUpstreamError || oe.Sent {
		t.Fatalf("upload on a plain outbound: %v", err)
	}
}
