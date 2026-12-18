package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
	"rogue.local/journal"
)

type eventLogger interface{ Log(journal.Event) }

func logWindowsError(log eventLogger, name, mode, stage string, err error) {
	log.Log(journal.Event{Name: name, Mode: mode, Stage: stage, Err: err, Client: journal.ClientData{WindowsCode: windowsCode(err)}})
}

func logPolicy(log eventLogger, mode, stage string, expected, actual uint32, err error) {
	if err != nil {
		logWindowsError(log, "wfp_error", mode, stage, err)
	} else if expected != actual {
		log.Log(journal.Event{Name: "wfp_error", Mode: mode, Stage: stage, Reason: "policy_mismatch",
			Client: journal.ClientData{Blocks: journal.BlockCounts{Expected: expected, Installed: actual}}})
	}
}

var processMemory = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func processUsage() (cpuUS int64, rssKiB, peakKiB uint64) {
	cpuUS = -1
	h := windows.CurrentProcess()
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		ticks := func(t windows.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) }
		cpuUS = (ticks(kernel) + ticks(user)) / 10
	}
	// PROCESS_MEMORY_COUNTERS uses SIZE_T for all fields after PageFaultCount.
	var counters struct {
		Size, PageFaults           uint32
		PeakWorkingSet, WorkingSet uintptr
		QuotaAndPagefile           [6]uintptr
	}
	counters.Size = uint32(unsafe.Sizeof(counters))
	if processMemory.Find() == nil {
		if ok, _, _ := processMemory.Call(uintptr(h), uintptr(unsafe.Pointer(&counters)), uintptr(counters.Size)); ok != 0 {
			rssKiB, peakKiB = uint64(counters.WorkingSet)/1024, uint64(counters.PeakWorkingSet)/1024
		}
	}
	return
}
