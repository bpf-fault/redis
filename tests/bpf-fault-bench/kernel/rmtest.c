// SPDX-License-Identifier: GPL-2.0-only
/*
 * Functional test for bpf_fault handle_remove() and
 * BPF_FAULT_FLAG_WP_UNPOPULATED.
 *
 * A 64-page anonymous region: pages 0..47 populated (page i filled with
 * byte i+1), 48..63 never touched.  The region is WP-registered and
 * write-protected, then a scripted sequence of writes, madvise() and
 * munmap() calls is run; after each step the ring buffer is drained and
 * compared to the exact expected list of (type, page, contents) events.
 *
 * Run as root.  Four configurations: {full ops, WP-only ops} x
 * {WP_UNPOPULATED, plain WP}.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "rmtest.skel.h"

#define PS 4096UL
#define NP 64

enum { T_MISSING, T_WP, T_REMOVE, T_UNMAP };
static const char *tname[] = { "MISSING", "WP", "REMOVE", "UNMAP" };

#ifndef BPF_FAULT_FLAG_WP_UNPOPULATED
#define BPF_FAULT_FLAG_WP_UNPOPULATED (1U << 2)
#endif

struct ev {
	__u64 addr;
	__u32 type;
	__u32 has_page;
	__u8 data[PS];
};

#define MAXEV 256
static struct ev got[MAXEV];
static int ngot;
static char *base;
static int fails, passes;

static int on_event(void *ctx, void *data, size_t sz)
{
	if (ngot < MAXEV)
		memcpy(&got[ngot], data, sizeof(struct ev));
	ngot++;
	return 0;
}

static int wp_cmd(int link_fd, unsigned long start, unsigned long len,
		  bool enable)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.link_fault_cmd.link_fd = link_fd;
	attr.link_fault_cmd.flags = enable ? BPF_FAULT_WP_ENABLE : 0;
	attr.link_fault_cmd.start = start;
	attr.link_fault_cmd.len = len;
	return syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &attr, sizeof(attr));
}

struct exp {
	int type;
	int page;
	int fill;	/* expected byte value of every byte; -1 = no page */
};

static bool page_is(const __u8 *d, int fill)
{
	for (unsigned long i = 0; i < PS; i++)
		if (d[i] != (__u8)fill)
			return false;
	return true;
}

static void check(struct ring_buffer *rb, const char *step,
		  const struct exp *e, int ne)
{
	bool ok = true;

	ngot = 0;
	ring_buffer__consume(rb);
	if (ngot != ne) {
		ok = false;
	} else {
		for (int i = 0; i < ne; i++) {
			struct ev *g = &got[i];
			int page = (int)((g->addr - (unsigned long)base) / PS);

			if ((int)g->type != e[i].type || page != e[i].page)
				ok = false;
			else if (e[i].fill < 0 ? g->has_page :
				 (!g->has_page || !page_is(g->data, e[i].fill)))
				ok = false;
		}
	}
	if (ok) {
		passes++;
		printf("  PASS %s (%d events)\n", step, ne);
		return;
	}
	fails++;
	printf("  FAIL %s: expected %d events, got %d\n", step, ne, ngot);
	for (int i = 0; i < ne; i++)
		printf("     want %-6s page %2d fill %d\n", tname[e[i].type],
		       e[i].page, e[i].fill);
	for (int i = 0; i < ngot && i < MAXEV; i++)
		printf("     got  %-6s page %2ld has_page %u byte0 %u\n",
		       got[i].type < 4 ? tname[got[i].type] : "?",
		       (long)((got[i].addr - (unsigned long)base) / PS),
		       got[i].has_page, got[i].data[0]);
}

#define P(i) (base + (i) * PS)
#define CHECK(step, ...) do {					\
	static const struct exp _e[] = { __VA_ARGS__ };		\
	check(rb, step, _e, sizeof(_e) / sizeof(_e[0]));	\
} while (0)
#define CHECK0(step) check(rb, step, NULL, 0)

static void run(bool full, bool unpop)
{
	struct rmtest_bpf *skel;
	struct ring_buffer *rb;
	struct bpf_link *link;
	unsigned int flags = BPF_FAULT_FLAG_WP;
	int lfd;

	printf("== ops=%s flags=WP%s ==\n", full ? "full" : "wp_only",
	       unpop ? "|WP_UNPOPULATED" : "");

	base = mmap(NULL, NP * PS, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) {
		perror("mmap");
		exit(1);
	}
	madvise(base, NP * PS, MADV_NOHUGEPAGE);
	for (int i = 0; i < 48; i++)
		memset(P(i), i + 1, PS);

	skel = rmtest_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "open_and_load failed\n");
		exit(1);
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event,
			      NULL, NULL);
	if (unpop)
		flags |= BPF_FAULT_FLAG_WP_UNPOPULATED;
	link = bpf_map__attach_fault_ops(full ? skel->maps.ops_full :
					 skel->maps.ops_wp_only,
					 base, NP * PS, flags);
	if (!link) {
		fprintf(stderr, "attach_fault_ops: %s\n", strerror(errno));
		exit(1);
	}
	lfd = bpf_link__fd(link);
	if (wp_cmd(lfd, (unsigned long)base, NP * PS, true)) {
		fprintf(stderr, "WP enable: %s\n", strerror(errno));
		exit(1);
	}

	/* S1: write a populated page -> one WP event with the pre-image. */
	P(1)[100] = 0xaa;
	CHECK("S1 write populated", { T_WP, 1, 2 });

	/* S2: second write to the same page -> nothing. */
	P(1)[200] = 0xbb;
	CHECK0("S2 rewrite resolved page");

	/* S3: DONTNEED on protected populated pages. */
	madvise(P(4), 4 * PS, MADV_DONTNEED);
	if (full)
		CHECK("S3 DONTNEED populated", { T_REMOVE, 4, 5 },
		      { T_REMOVE, 5, 6 }, { T_REMOVE, 6, 7 },
		      { T_REMOVE, 7, 8 });
	else
		CHECK0("S3 DONTNEED populated (no cb)");

	/* S4: write a discarded page -> no event (protection gone). */
	P(4)[0] = 0xcc;
	CHECK0("S4 write after DONTNEED");
	if (P(4)[0] != (char)0xcc || P(4)[1] != 0)
		printf("  WARN page 4 contents unexpected\n");

	/* S5: first write to a never-populated page. */
	P(50)[0] = 0xdd;
	if (unpop)
		CHECK("S5 write unpopulated", { T_WP, 50, 0 });
	else
		CHECK0("S5 write unpopulated (untracked)");

	/* S6: DONTNEED on protected never-populated pages. */
	madvise(P(52), 2 * PS, MADV_DONTNEED);
	if (unpop && full)
		CHECK("S6 DONTNEED unpopulated", { T_REMOVE, 52, 0 },
		      { T_REMOVE, 53, 0 });
	else
		CHECK0("S6 DONTNEED unpopulated");

	/* S7: MADV_FREE reports, protection stays: a later write faults. */
	madvise(P(8), PS, MADV_FREE);
	if (full)
		CHECK("S7a MADV_FREE", { T_REMOVE, 8, 9 });
	else
		CHECK0("S7a MADV_FREE (no cb)");
	P(8)[0] = 0xee;
	CHECK("S7b write after MADV_FREE", { T_WP, 8, 9 });

	/* S8: resolved (already saved) pages are not reported. */
	if (wp_cmd(lfd, (unsigned long)P(10), 2 * PS, false))
		printf("  WARN resolve failed: %s\n", strerror(errno));
	madvise(P(10), 2 * PS, MADV_DONTNEED);
	CHECK0("S8 DONTNEED resolved pages");

	/* S9: reads never report. */
	if (*(volatile char *)P(9) != 10)
		printf("  WARN page 9 contents unexpected\n");
	CHECK0("S9 read");

	/* S10: munmap of protected populated pages. */
	munmap(P(12), 4 * PS);
	if (full)
		CHECK("S10 munmap populated", { T_UNMAP, 12, 13 },
		      { T_UNMAP, 13, 14 }, { T_UNMAP, 14, 15 },
		      { T_UNMAP, 15, 16 });
	else
		CHECK0("S10 munmap (no cb)");

	/* S11: MAP_FIXED over protected pages unmaps them first. */
	if (mmap(P(16), 2 * PS, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
		perror("mmap fixed");
	if (full)
		CHECK("S11 MAP_FIXED", { T_UNMAP, 16, 17 },
		      { T_UNMAP, 17, 18 });
	else
		CHECK0("S11 MAP_FIXED (no cb)");
	P(16)[0] = 1;	/* new, unregistered mapping: no event */
	CHECK0("S11b write new mapping");

	/* S12: munmap of protected never-populated pages. */
	munmap(P(56), 2 * PS);
	if (unpop && full)
		CHECK("S12 munmap unpopulated", { T_UNMAP, 56, 0 },
		      { T_UNMAP, 57, 0 });
	else
		CHECK0("S12 munmap unpopulated");

	/* S13: a read-faulted (zero page) protected page, then DONTNEED. */
	(void)*(volatile char *)P(60);
	CHECK0("S13a read unpopulated");
	madvise(P(60), PS, MADV_DONTNEED);
	if (unpop && full)
		CHECK("S13b DONTNEED zero-page pte", { T_REMOVE, 60, 0 });
	else
		CHECK0("S13b DONTNEED zero-page pte");

	/* S14: plain write elsewhere still works. */
	P(20)[0] = 0x11;
	CHECK("S14 write populated", { T_WP, 20, 21 });

	/* S15: after the link is gone nothing is reported or blocked. */
	bpf_link__destroy(link);
	P(30)[0] = 0x22;
	P(62)[0] = 0x22;
	madvise(P(31), PS, MADV_DONTNEED);
	CHECK0("S15 after link destroy");
	if (P(30)[0] != 0x22 || P(30)[1] != 31)
		printf("  WARN page 30 contents unexpected\n");

	ring_buffer__free(rb);
	rmtest_bpf__destroy(skel);
	munmap(base, NP * PS);
}

int main(void)
{
	run(true, true);
	run(true, false);
	run(false, true);
	run(false, false);
	printf("=== %d passed, %d failed ===\n", passes, fails);
	return fails ? 1 : 0;
}
