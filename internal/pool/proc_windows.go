//go:build windows

package pool

import (
	"context"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	createNoWindow                  = 0x08000000
	processTerminate                = 0x0001
	processSetQuota                 = 0x0100
	processQueryLimitedInformation  = 0x1000
	jobObjectBasicProcessIdListClass = 3
	jobObjectExtendedLimitInfoClass  = 9
	jobObjectLimitKillOnJobClose    = 0x00002000
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	psapiDLL                 = syscall.NewLazyDLL("psapi.dll")
	procCreateJobObjectW     = kernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject     = kernel32.NewProc("SetInformationJobObject")
	procQueryInfoJobObject   = kernel32.NewProc("QueryInformationJobObject")
	procAssignProcessToJob   = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject   = kernel32.NewProc("TerminateJobObject")
	procGetProcessMemoryInfo = psapiDLL.NewProc("GetProcessMemoryInfo")
)

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

type procControl struct {
	job syscall.Handle
}

func configureCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNoWindow,
	}
}

func initProcControl(cmd *exec.Cmd) *procControl {
	ctrl := &procControl{}
	if cmd == nil || cmd.Process == nil {
		return ctrl
	}

	jobRaw, _, _ := procCreateJobObjectW.Call(0, 0)
	if jobRaw == 0 {
		return ctrl
	}
	job := syscall.Handle(jobRaw)

	var info jobObjectExtendedLimitInfo
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	ok, _, _ := procSetInfoJobObject.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if ok == 0 {
		_ = syscall.CloseHandle(job)
		return ctrl
	}

	hProc, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(job)
		return ctrl
	}
	defer syscall.CloseHandle(hProc)

	assigned, _, _ := procAssignProcessToJob.Call(uintptr(job), uintptr(hProc))
	if assigned == 0 {
		_ = syscall.CloseHandle(job)
		return ctrl
	}

	ctrl.job = job
	return ctrl
}

func (c *procControl) killTree(cmd *exec.Cmd, reaped bool) {
	if c != nil && c.job != 0 {
		if r1, _, _ := procTerminateJobObject.Call(uintptr(c.job), 1); r1 != 0 {
			return
		}
	}
	if reaped || cmd == nil || cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tk := exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", pid)
	tk.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	if err := tk.Run(); err != nil {
		_ = cmd.Process.Kill()
	}
}

type jobObjectBasicProcessIdList struct {
	NumberOfAssignedProcesses uint32
	NumberOfProcessIdsInList  uint32
	ProcessIdList             [64]uintptr
}

func queryPIDMemoryBytes(pid uint32) uint64 {
	if pid == 0 {
		return 0
	}
	hProc, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(hProc)

	var pmc processMemoryCounters
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	r1, _, _ := procGetProcessMemoryInfo.Call(
		uintptr(hProc),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.CB),
	)
	if r1 == 0 {
		return 0
	}
	return uint64(pmc.WorkingSetSize)
}

func (c *procControl) memoryBytes(cmd *exec.Cmd) uint64 {
	// Sum WorkingSetSize across every process in the Job Object (captures npx -> cmd -> node trees).
	if c != nil && c.job != 0 {
		var list jobObjectBasicProcessIdList
		var retLen uint32
		r1, _, _ := procQueryInfoJobObject.Call(
			uintptr(c.job),
			uintptr(jobObjectBasicProcessIdListClass),
			uintptr(unsafe.Pointer(&list)),
			unsafe.Sizeof(list),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if (r1 != 0 || list.NumberOfProcessIdsInList > 0) && list.NumberOfProcessIdsInList > 0 {
			n := int(list.NumberOfProcessIdsInList)
			if n > len(list.ProcessIdList) {
				n = len(list.ProcessIdList)
			}
			var total uint64
			for i := 0; i < n; i++ {
				total += queryPIDMemoryBytes(uint32(list.ProcessIdList[i]))
			}
			if total > 0 {
				return total
			}
		}
	}
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	return queryPIDMemoryBytes(uint32(cmd.Process.Pid))
}

func (c *procControl) close() {
	if c != nil && c.job != 0 {
		_ = syscall.CloseHandle(c.job)
		c.job = 0
	}
}
