//go:build unix

package app

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

const browserPlatformHelp = " With a controlling terminal the command stays in the foreground group, including when input is piped; Ctrl-C and Ctrl-Z reach both. Ending only the wrapper from outside stops the direct command; processes it started are not stopped."

func browserHasTerminal() bool {
	f, err := os.OpenFile("/dev/tty", os.O_RDONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// Only a command without a controlling terminal needs an isolated group for cancellation.
func browserProcess(cmd *exec.Cmd, terminal bool) (stop func()) {
	if !terminal {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	deadline := make(chan time.Time, 1)
	cmd.Cancel = func() error {
		if !terminal {
			deadline <- time.Now().Add(browserStop)
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	return func() {
		if cmd.Process == nil || terminal {
			return
		}
		var until time.Time
		select {
		case until = <-deadline:
		default:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			until = time.Now().Add(browserStop)
		}
		for time.Now().Before(until) {
			if err := syscall.Kill(-cmd.Process.Pid, 0); err == syscall.ESRCH {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
