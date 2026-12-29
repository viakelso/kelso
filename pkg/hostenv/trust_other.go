//go:build !unix

package hostenv

import "os"

// trusted only checks the kind of path where there are no Unix owners and modes.
func trusted(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if dir != fi.IsDir() {
		return errUntrusted
	}
	return nil
}
