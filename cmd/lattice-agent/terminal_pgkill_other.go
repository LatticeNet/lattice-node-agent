//go:build !unix

package main

import "os/exec"

// terminalSetPGID is a no-op on platforms without POSIX process groups.
func terminalSetPGID(cmd *exec.Cmd) {}

// terminalKillProcessGroup kills the single shell process and reaps it; process
// groups are unavailable on this platform.
func terminalKillProcessGroup(cmd *exec.Cmd) {
	terminalSignalKill(cmd)
	_ = cmd.Wait()
}

// terminalSignalKill is terminalKillProcessGroup without the reaping, for a
// caller that already has a goroutine in cmd.Wait.
func terminalSignalKill(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
