//go:build unix

package app

import "syscall"

func (m realMachine) socketGroup() (uint32, error) {
	socket := m.socket
	if socket == "" {
		socket = dockerSocket
	}
	var st syscall.Stat_t
	if err := syscall.Stat(socket, &st); err != nil {
		return 0, err
	}
	return st.Gid, nil
}
