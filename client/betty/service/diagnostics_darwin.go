package main

/*
#include <mach/mach.h>

static int betty_memory(mach_task_basic_info_data_t *info) {
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    return task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)info, &count);
}
*/
import "C"

import "golang.org/x/sys/unix"

func processUsage() (cpuUS int64, rssKiB, peakKiB uint64) {
	cpuUS = -1
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		cpuUS = (usage.Utime.Nano() + usage.Stime.Nano()) / 1000
	}
	var info C.mach_task_basic_info_data_t
	if C.betty_memory(&info) == C.KERN_SUCCESS {
		rssKiB = uint64(info.resident_size) / 1024
		peakKiB = uint64(info.resident_size_max) / 1024
	}
	return
}
