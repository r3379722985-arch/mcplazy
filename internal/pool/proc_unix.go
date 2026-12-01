//go:build !windows

package pool

import (
	"os/exec"
	"syscall"
)

type procControl struct {
	pgid int
}

func configureCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func initProcControl(cmd *exec.Cmd) *procControl {
	if cmd == nil || cmd.Process == nil {
		return &procControl{}
	}
	return &procControl{pgid: cmd.Process.Pid}
}

func (c *procControl) killTree(cmd *exec.Cmd, reaped bool) {
	if c != nil && c.pgid > 0 {
		// Kill the entire process group (-pgid), catching live grandchildren even if parent exited.
		if err := syscall.Kill(-c.pgid, syscall.SIGKILL); err == nil {
			return
		}
	}
	if !reaped && cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (c *procControl) close() {}
