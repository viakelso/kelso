//go:build !linux

package agentiface

import (
	"errors"
	"os"
)

type pty struct{ tty *os.File }

func openPTY() (*pty, error) { return nil, errors.New("no pseudo-terminal helper on this platform") }

func (p *pty) Close() {}
