//go:build !unix

package config

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

const staleLock = 5 * time.Minute

// lock creates path exclusively, polling until ctx ends. A lock older than staleLock is taken as abandoned; that is
// longer than a refresh can hold it (the HTTP client's two-minute timeout), so two processes never both refresh.
func lock(ctx context.Context, path string) (func(), error) {
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("config: lock: %w", err)
		}
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) > staleLock {
			_ = os.Remove(path)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}
