package app

import "os/exec"

const browserPlatformHelp = " On Windows processes that the command started are not stopped; their access to the browser ends with the session."

func browserHasTerminal() bool { return false }

func browserProcess(cmd *exec.Cmd, _ bool) func() {
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
}
