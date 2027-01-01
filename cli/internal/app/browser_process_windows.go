package app

import "os/exec"

const browserPlatformHelp = " On Windows cancellation ends only the direct command; its descendants may continue until the browser session ends."

func browserProcess(cmd *exec.Cmd, _ bool) func() {
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
}
