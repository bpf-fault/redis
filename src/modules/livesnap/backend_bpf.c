// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap backend "bpf": bpf_fault write protection.
 *
 * The struct_ops program in snap.bpf.c runs in the faulting thread: it
 * copies a written page's pre-image into a BPF ring buffer and lets the
 * write proceed, so the writer never blocks.  Its handle_remove callback
 * does the same for pages about to be discarded by madvise() or munmap(),
 * so jemalloc can keep purging during a snapshot.  The scanner thread
 * drains the ring into the image.  A pre-image that is missing (ring full,
 * page not resident) fails the snapshot.
 *
 * The link is attached to a private dummy page, which is excluded from the
 * image, and the heap ranges are registered with it at the freeze.
 *
 * START option NOREMOVE attaches a program without handle_remove (a
 * negative control).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "livesnap.h"
#include "snap.skel.h"

#ifndef BPF_FAULT_FLAG_WP_UNPOPULATED
#define BPF_FAULT_FLAG_WP_UNPOPULATED (1U << 2)
#endif

struct bpf_state {
	struct snap_bpf *skel;
	struct ring_buffer *rb;
	struct bpf_link *link;
	int link_fd;
	void *dummy;
	bool noremove;
};

static struct bpf_state *B;		/* MAP_SHARED, set once at load */

static int rb_cb(void *ctx, void *data, size_t sz)
{
	const struct snap_rec *h = data;

	apply_rec(h, sz >= sizeof(struct snap_rec_data) ?
		  ((struct snap_rec_data *)data)->data : NULL);
	return 0;
}

/*
 * Keep the BPF maps out of fork(): libbpf maps the ring buffer with
 * vm_insert_page (VM_MIXEDMAP), so fork() would copy its page tables, which
 * would inflate the fork/RDB baselines.  Children never use them.
 */
static void dontfork_maps(RedisModuleCtx *ctx)
{
	size_t len;
	char *p, *end;
	u64 bytes = 0;

	if (read_maps(&len))
		return;
	for (p = mapsbuf, end = mapsbuf + len; p < end;) {
		char *nl = memchr(p, '\n', end - p);
		unsigned long a, b;
		int consumed = 0;

		if (!nl)
			nl = end;
		*nl = 0;
		/*
		 * Match the pathname exactly: a substring match would also
		 * catch files under a path containing "bpf", such as the
		 * redis-server binary itself, and a forked child would lose
		 * its code.
		 */
		if (sscanf(p, "%lx-%lx %*s %*s %*s %*s %n", &a, &b,
			   &consumed) == 2 && consumed &&
		    !strcmp(p + consumed, "anon_inode:bpf-map") &&
		    b - a >= (1UL << 20) &&
		    !madvise((void *)a, b - a, MADV_DONTFORK))
			bytes += b - a;
		p = nl + 1;
	}
	RedisModule_Log(ctx, "notice", "livesnap: %llu MiB of bpf mappings "
			"marked MADV_DONTFORK", (unsigned long long)(bytes >> 20));
}

static int bpf_init(RedisModuleCtx *ctx)
{
	u64 rb = 1ULL << 20;
	int err;

	B = shmalloc(sizeof(*B), true);
	if (!B)
		return -ENOMEM;
	B->link_fd = -1;
	B->skel = snap_bpf__open();
	if (!B->skel)
		return -errno;
	/* ring buffer sized from BUF (a power of two) */
	while (rb < S->buf_bytes)
		rb <<= 1;
	bpf_map__set_max_entries(B->skel->maps.ring, rb);
	err = snap_bpf__load(B->skel);
	if (err) {
		RedisModule_Log(ctx, "warning", "bpf load failed: %d", err);
		return err;
	}
	B->rb = ring_buffer__new(bpf_map__fd(B->skel->maps.ring), rb_cb,
				 NULL, NULL);
	if (!B->rb)
		return -errno;
	dontfork_maps(ctx);
	return 0;
}

static bool bpf_option(const char *opt)
{
	if (!opt) {
		B->noremove = false;
		return true;
	}
	if (strcasecmp(opt, "NOREMOVE"))
		return false;
	B->noremove = true;
	return true;
}

static int reset_ctrs(void)
{
	int ncpu = libbpf_num_possible_cpus();
	u64 zeros[512] = { 0 };

	if (ncpu <= 0 || ncpu > 512)
		return -EINVAL;
	for (u32 k = 0; k < CTR_MAX; k++)
		bpf_map_update_elem(bpf_map__fd(B->skel->maps.ctrs), &k, zeros,
				    0);
	return 0;
}

static int bpf_prepare(void)
{
	unsigned flags = BPF_FAULT_FLAG_WP;

	if (!S->nounpop)
		flags |= BPF_FAULT_FLAG_WP_UNPOPULATED;
	ring_buffer__consume(B->rb);	/* stale records */
	reset_ctrs();
	B->dummy = mmap(NULL, PS, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (B->dummy == MAP_FAILED) {
		B->dummy = NULL;
		return -errno;
	}
	S->exclude_start = (u64)B->dummy;
	S->exclude_len = PS;
	B->link = bpf_map__attach_fault_ops(
		B->noremove ? B->skel->maps.snap_ops_noremove :
			   B->skel->maps.snap_ops,
		B->dummy, PS, flags);
	if (!B->link)
		return -errno;
	B->link_fd = bpf_link__fd(B->link);
	return 0;
}

static int bpf_register(u64 start, u64 len)
{
	return bpf_link__fault_register(B->link_fd, start, len);
}

static int bpf_protect(u64 start, u64 len, bool enable)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.link_fault_cmd.link_fd = B->link_fd;
	attr.link_fault_cmd.flags = enable ? BPF_FAULT_WP_ENABLE : 0;
	attr.link_fault_cmd.start = start;
	attr.link_fault_cmd.len = len;
	return syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &attr, sizeof(attr)) ?
	       -errno : 0;
}

static void bpf_drain(void)
{
	u64 backlog = ring__avail_data_size(ring_buffer__ring(B->rb, 0));

	if (backlog > S->st.max_backlog)
		S->st.max_backlog = backlog;
	ring_buffer__consume(B->rb);
}

/*
 * Scanner thread, scan done.  Release the link here rather than in the
 * main-thread teardown: it resets write protection over every registered
 * range under mmap_write_lock (~25 ms/GiB), which must not stall the event
 * loop.
 */
static void bpf_release(void)
{
	if (!B->link)
		return;
	bpf_link__destroy(B->link);
	B->link = NULL;
	B->link_fd = -1;
}

static void bpf_teardown(void)
{
	int ncpu = libbpf_num_possible_cpus();
	u64 vals[512] = { 0 };
	u32 k = CTR_DROP;

	bpf_release();		/* resolves leftovers */
	if (B->dummy)
		munmap(B->dummy, PS);
	B->dummy = NULL;
	S->exclude_start = S->exclude_len = 0;
	/* account drops */
	if (ncpu > 0 && ncpu <= 512 &&
	    !bpf_map_lookup_elem(bpf_map__fd(B->skel->maps.ctrs), &k, vals))
		for (int i = 0; i < ncpu; i++)
			S->st.drops += vals[i];
}

const struct snap_backend bpf_backend = {
	.name = "bpf",
	.saves_discarded = true,
	.init = bpf_init,
	.option = bpf_option,
	.prepare = bpf_prepare,
	.register_range = bpf_register,
	.protect = bpf_protect,
	.drain = bpf_drain,
	.release = bpf_release,
	.teardown = bpf_teardown,
};
