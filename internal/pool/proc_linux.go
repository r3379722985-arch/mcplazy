//go:build linux

package pool

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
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
	pid := cmd.Process.Pid
	var warn string
	if maxMemoryMB > 0 {
		limitBytes := uint64(maxMemoryMB) * 1024 * 1024
		rl := syscall.Rlimit{Cur: limitBytes, Max: limitBytes}
		_, _, errno := syscall.Syscall6(
			syscall.SYS_PRLIMIT64,
			uintptr(pid),
			uintptr(syscall.RLIMIT_AS),
			uintptr(unsafe.Pointer(&rl)),
			0, 0, 0,
		)
		if errno != 0 {
			warn = fmt.Sprintf("Linux prlimit64(RLIMIT_AS=%dMB) failed: %v", maxMemoryMB, errno)
		}
	}
	return &procControl{pgid: pid}, warn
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

func readProcRSSBytes(pidStr string, pageSize uint64) uint64 {
	data, err := os.ReadFile("/proc/" + pidStr + "/statm")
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
	return pages * pageSize
}

func readProcPGID(pidStr string) int {
	data, err := os.ReadFile("/proc/" + pidStr + "/stat")
	if err != nil {
		return 0
	}
	s := string(data)
	// Process comm is wrapped in parentheses and may contain spaces; parse fields after the last ')'.
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	// After ") ": [0]=state, [1]=ppid, [2]=pgrp
	if len(fields) < 3 {
		return 0
	}
	pgid, err := strconv.Atoi(fields[2])
	if err != nil {
		return 0
	}
	return pgid
}

func (c *procControl) memoryBytes(cmd *exec.Cmd) uint64 {
	pageSize := uint64(os.Getpagesize())
	if c != nil && c.pgid > 0 {
		entries, err := os.ReadDir("/proc")
		if err == nil {
			var total uint64
			for _, ent := range entries {
				name := ent.Name()
				if len(name) == 0 || name[0] < '0' || name[0] > '9' {
					continue
				}
				if readProcPGID(name) == c.pgid {
					total += readProcRSSBytes(name, pageSize)
				}
			}
			if total > 0 {
				return total
			}
		}
	}
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	return readProcRSSBytes(strconv.Itoa(cmd.Process.Pid), pageSize)
}

func (c *procControl) close() {}
