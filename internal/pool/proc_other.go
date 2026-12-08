//go:build !linux && !windows

package pool

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type procControl struct {
	pgid int
}

func configureCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func initProcControl(cmd *exec.Cmd, maxMemoryMB, maxProcesses, maxCPUPercent int) (*procControl, string) {
	if cmd == nil || cmd.Process == nil {
		return &procControl{}, ""
	}
	return &procControl{pgid: cmd.Process.Pid}, ""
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-o", "rss=", "-p", strconv.Itoa(cmd.Process.Pid)).Output()
	if err != nil {
		return 0
	}
	kb, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return kb * 1024
}

func (c *procControl) close() {}
