//go:build !unix

package config

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
)

// Without O_NOFOLLOW and with reparse points (Windows), kelso doesn't write downloads to local paths: every
// primitive refuses with file_refused, reason platform, and WriteRoots.Open refuses before reaching them.

func refusedHere() error { return CheckPlatform(runtime.GOOS) }

func openRoot(string, bool) (*os.File, error)          { return nil, refusedHere() }
func openBeneath(*os.File, []string) (*os.File, error) { return nil, refusedHere() }
func statAt(*os.File, string) (fileKind, error)        { return kindNone, refusedHere() }
func openParent(*os.File) (*os.File, error)            { return nil, refusedHere() }
func idOf(fs.FileInfo) (fileID, bool)                  { return fileID{}, false }
func createTemp(*os.File) (*os.File, string, error)    { return nil, "", refusedHere() }
func unlinkAt(*os.File, string) error                  { return refusedHere() }
func renameAt(*os.File, string, string) error          { return refusedHere() }
func renameNoReplace(*os.File, string, string) error   { return refusedHere() }

const tempPrefix, tempSuffix = ".kelso-download-", ".part"

var errNoLinks = errors.New("config: hard links are not supported here")

func checkOwner(*os.File, string) error { return refusedHere() }
func sweepStale(*os.File)               {}
