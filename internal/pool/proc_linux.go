//go:build linux

package pool

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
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
		if err := syscall.Kill(-c.pgid, syscall.SIGKILL); err == nil {
			return
		}
	}
	if !reaped && cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (c *procControl) memoryBytes(cmd *exec.Cmd) uint64 {
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize())
}

func (c *procControl) close() {}
