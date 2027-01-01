//go:build unix

package app

import (
	"os/exec"
	"syscall"
)

const browserPlatformHelp = ""

// A nonterminal command has its own process group. A foreground terminal group already receives Ctrl-C together.
func browserProcess(cmd *exec.Cmd, terminal bool) (force func()) {
	if !terminal {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Cancel = func() error {
		if !terminal {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	return func() {
		if cmd.Process != nil && !terminal {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
}
