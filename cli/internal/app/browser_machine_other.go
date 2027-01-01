//go:build !unix

package app

import "errors"

func (realMachine) socketGroup() (uint32, error) {
	return 0, errors.New("kelso's browser worker runs on Linux only")
}
