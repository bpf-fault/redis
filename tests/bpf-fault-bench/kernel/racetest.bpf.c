// SPDX-License-Identifier: GPL-2.0-only
/*
 * racetest: for every bpf_fault WP fault, record the time the program ran in
 * a per-page slot (atomic max), then let the write through.  The slots are a
 * mmapped array, so user space sees each update directly; a ring buffer
 * would hold back records behind a preempted, not yet submitted reservation.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);		/* set to NPAGES by the loader */
} ts SEC(".maps");

__u64 region_base;
__u64 faults;

SEC("struct_ops/handle_wp_fault")
int BPF_PROG(race_wp, struct bpf_fault_ops_ctx *fctx, unsigned char *page)
{
	__u32 idx = (fctx->address - region_base) >> 12;
	__u64 now = bpf_ktime_get_ns(), old;
	__u64 *slot = bpf_map_lookup_elem(&ts, &idx);

	__sync_fetch_and_add(&faults, 1);
	if (!slot)
		return 0;
	for (int i = 0; i < 8; i++) {
		old = *(volatile __u64 *)slot;
		if (old >= now)
			break;
		if (__sync_val_compare_and_swap(slot, old, now) == old)
			break;
	}
	return 0;
}

SEC(".struct_ops.link")
struct fault_ops race_ops = {
	.handle_wp_fault = (void *)race_wp,
};
