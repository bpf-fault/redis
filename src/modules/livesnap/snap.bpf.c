// SPDX-License-Identifier: GPL-2.0-only
/*
 * bpf_fault program for Redis live snapshots (livesnap module).
 *
 * handle_wp_fault: a write hit a still-protected page; push its pre-image
 * to the ring buffer and let the write proceed (no blocking).
 *
 * handle_remove: a still-protected page is about to be discarded by
 * madvise()/munmap() (jemalloc purging); push its contents the same way.
 *
 * Records: struct snap_rec header, followed by PAGE_SIZE bytes of data for
 * REC_DATA.  REC_ZERO means the pre-image is all zeroes (zero-page or
 * never-populated PTE); REC_LOST means the contents were not resident
 * (swapped out) and the snapshot cannot be completed.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "snap_rec.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024 * 1024); /* resized by the loader */
} ring SEC(".maps");

/* Per-CPU counters, indexed by enum snap_ctr. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CTR_MAX);
	__type(key, __u32);
	__type(value, __u64);
} ctrs SEC(".maps");

static __always_inline void bump(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&ctrs, &idx);

	if (c)
		(*c)++;
}

/*
 * Set by user space (mmapped .bss).  1 during the pre-protect phase: record
 * only which pages were written or discarded, so they can be protected again
 * at the freeze; 0 once the snapshot point has passed: capture pre-images.
 */
volatile __u32 record_only;

/* Returns true if the event was handled as a pre-protect dirty record. */
static __always_inline bool record_dirty(__u64 addr, __u32 src)
{
	struct snap_rec *r;

	if (!record_only)
		return false;
	bump(CTR_DIRTY);
	r = bpf_ringbuf_reserve(&ring, sizeof(*r), 0);
	if (!r) {
		bump(CTR_DROP);
		return true;
	}
	r->addr = addr & ~(SNAP_PAGE_SIZE - 1ULL);
	r->kind = REC_DIRTY;
	r->src = src;
	bpf_ringbuf_submit(r, BPF_RB_NO_WAKEUP);
	return true;
}

static __always_inline void push(__u64 addr, __u32 src, unsigned char *page,
				 __u32 lost)
{
	if (page) {
		struct snap_rec_data *r;

		r = bpf_ringbuf_reserve(&ring, sizeof(*r), 0);
		if (!r) {
			bump(CTR_DROP);
			return;
		}
		r->hdr.addr = addr;
		r->hdr.kind = REC_DATA;
		r->hdr.src = src;
		bpf_probe_read_kernel(r->data, SNAP_PAGE_SIZE, page);
		bpf_ringbuf_submit(r, BPF_RB_NO_WAKEUP);
	} else {
		struct snap_rec *r;

		r = bpf_ringbuf_reserve(&ring, sizeof(*r), 0);
		if (!r) {
			bump(CTR_DROP);
			return;
		}
		r->addr = addr;
		r->kind = lost ? REC_LOST : REC_ZERO;
		r->src = src;
		bpf_ringbuf_submit(r, BPF_RB_NO_WAKEUP);
	}
}

SEC("struct_ops/handle_wp_fault")
int BPF_PROG(snap_wp, struct bpf_fault_ops_ctx *fctx, unsigned char *page)
{
	if (record_dirty(fctx->address, SRC_WP))
		return 0;
	bump(CTR_WP);
	/* A present PTE without a normal page is the shared zero page. */
	push(fctx->address, SRC_WP, page, 0);
	return 0;
}

SEC("struct_ops/handle_remove")
void BPF_PROG(snap_remove, struct bpf_fault_ops_ctx *fctx, unsigned char *page)
{
	__u32 src = fctx->fault_type == KFAULT_UNMAP ? SRC_UNMAP : SRC_REMOVE;

	if (record_dirty(fctx->address, src))
		return;
	bump(src == SRC_UNMAP ? CTR_UNMAP : CTR_REMOVE);
	/* NULL page here means not resident: the pre-image is lost. */
	push(fctx->address, src, page, page == NULL);
}

/* Default: WP pre-images + removal notification. */
SEC(".struct_ops.link")
struct fault_ops snap_ops = {
	.handle_wp_fault = (void *)snap_wp,
	.handle_remove = (void *)snap_remove,
};

SEC("struct_ops/handle_wp_fault")
int BPF_PROG(snap_wp_noremove, struct bpf_fault_ops_ctx *fctx,
	     unsigned char *page)
{
	if (record_dirty(fctx->address, SRC_WP))
		return 0;
	bump(CTR_WP);
	push(fctx->address, SRC_WP, page, 0);
	return 0;
}

/* Negative control: no removal notification (pre-patch behaviour). */
SEC(".struct_ops.link")
struct fault_ops snap_ops_noremove = {
	.handle_wp_fault = (void *)snap_wp_noremove,
};
