// SPDX-License-Identifier: GPL-2.0-only
/*
 * Functional test program for bpf_fault handle_remove + WP_UNPOPULATED.
 * Every WP fault and every remove notification is pushed to a ring buffer
 * with the page contents so userspace can check exactly what was reported.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

#define PAGE_SIZE 4096

struct ev {
	__u64 addr;
	__u32 type;     /* BPF_FAULT_WP / BPF_FAULT_REMOVE / BPF_FAULT_UNMAP */
	__u32 has_page;
	__u8 data[PAGE_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

static __always_inline void push(struct bpf_fault_ops_ctx *ctx,
				 unsigned char *page)
{
	struct ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	e->addr = ctx->address;
	e->type = ctx->fault_type;
	e->has_page = page != NULL;
	if (page)
		bpf_probe_read_kernel(e->data, PAGE_SIZE, page);
	bpf_ringbuf_submit(e, 0);
}

SEC("struct_ops/handle_wp_fault")
int BPF_PROG(handle_wp_fault, struct bpf_fault_ops_ctx *fctx,
	     unsigned char *page)
{
	push(fctx, page);
	return 0;
}

SEC("struct_ops/handle_remove")
void BPF_PROG(handle_remove, struct bpf_fault_ops_ctx *fctx,
	      unsigned char *page)
{
	push(fctx, page);
}

SEC("struct_ops/handle_wp_fault")
int BPF_PROG(handle_wp_fault_legacy, struct bpf_fault_ops_ctx *fctx,
	     unsigned char *page)
{
	push(fctx, page);
	return 0;
}

/* Full ops: WP + remove notification. */
SEC(".struct_ops.link")
struct fault_ops ops_full = {
	.handle_wp_fault = (void *)handle_wp_fault,
	.handle_remove = (void *)handle_remove,
};

/* Legacy ops: WP only, no remove callback (compat check). */
SEC(".struct_ops.link")
struct fault_ops ops_wp_only = {
	.handle_wp_fault = (void *)handle_wp_fault_legacy,
};
