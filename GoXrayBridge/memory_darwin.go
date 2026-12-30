//go:build darwin && cgo

package xray

/*
#include <mach/mach.h>
#include <stddef.h>
#include <stdint.h>

static int xenZReadPhysFootprint(uint64_t *outBytes) {
	task_vm_info_data_t vmInfo = {0};
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vmInfo, &count);
	if (kr != KERN_SUCCESS) {
		return 0;
	}
	size_t minCount = (offsetof(task_vm_info_data_t, phys_footprint) + sizeof(vmInfo.phys_footprint) + sizeof(natural_t) - 1) / sizeof(natural_t);
	if ((size_t)count < minCount) {
		return 0;
	}
	*outBytes = (uint64_t)vmInfo.phys_footprint;
	return 1;
}
*/
import "C"

func darwinPhysFootprintBytes() (uint64, bool) {
	var bytes C.uint64_t
	if C.xenZReadPhysFootprint(&bytes) == 0 {
		return 0, false
	}
	return uint64(bytes), true
}
