//go:build !linux

package filegate

import (
	"os"
	"path/filepath"
)

// openedPath resolves the path the file was opened by. The caller then checks that this path names the opened file
// (by identity), so a swap after the open is refused rather than followed.
func openedPath(_ *os.File, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// pseudoFile reports whether the open file is a kernel view; only Linux has one under the paths kelso may read.
func pseudoFile(*os.File) (bool, error) { return false, nil }
