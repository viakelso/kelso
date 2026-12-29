//go:build !unix

package localfile

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// lock creates path exclusively, polling until ctx ends; unlock removes it. A writer that crashed leaves it behind:
// the error then names the file to remove.
func lock(ctx context.Context, path string, waiting func()) (func(), error) {
	told := false
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // next to the keyring
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("localfile: lock the keyring: %w", err)
		}
		if !told && waiting != nil {
			waiting()
		}
		told = true
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("localfile: lock the keyring (remove %s if no other process holds it): %w", path, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
