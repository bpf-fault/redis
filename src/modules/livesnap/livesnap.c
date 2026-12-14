// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap: forkless live memory snapshots of a running Redis, as a module.
 *
 *   LIVESNAP START <sync|fork|uffd|bpf> <path> [VERIFY <oracle-path>]
 *                  [NOREMOVE] [NOUNPOP] [NOPURGE] [THREADS n]
 *   LIVESNAP STATUS
 *
 * THREADS n: threads that write-protect the heap at the freeze (default:
 * the module's THREADS load argument, default 1).
 *
 * The snapshot is a raw image of the process's private writable memory:
 * every anonymous rw-p mapping ([heap], jemalloc extents, thread stacks,
 * the executable's .bss) plus the executable's file-backed .data, taken at
 * a command boundary on the main thread.
 *
 *   sync  stop-the-world: write everything, then reply.
 *   fork  fork a child (RedisModule_Fork) that writes the image (COW).
 *   uffd  userfaultfd WP: a handler thread copies the pre-image of each
 *         first-written page into a staging ring and unblocks the writer.
 *   bpf   bpf_fault WP: the in-kernel handler copies pre-images (and, via
 *         handle_remove, pages jemalloc purges) into a BPF ring buffer;
 *         the writer never blocks.
 *
 * For uffd and bpf a scanner thread streams all pages to the image while
 * Redis keeps running: it drains the pre-image ring, writes resident pages
 * that have not been captured, and resolves write protection chunk by
 * chunk.  A page captured by the fault handler before the scanner reaches
 * it is skipped; one captured while or after the scanner wrote it is
 * drained later and overwrites the scanner's copy.  Either way the image
 * slot ends up holding the contents at freeze time.
 *
 * VERIFY additionally writes a stop-the-world image at the same freeze
 * point; snapcmp then compares the two byte for byte.
 *
 * All mutable module state lives in MAP_SHARED mappings (excluded from
 * the snapshot, which only takes rw-p mappings), and the worker threads
 * run on MAP_SHARED stacks, so the uffd handler never faults on its own
 * memory.  Workers avoid malloc and stdio.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "redismodule.h"
#include "snap_rec.h"
#include "snap.skel.h"

#ifndef BPF_FAULT_FLAG_WP_UNPOPULATED
#define BPF_FAULT_FLAG_WP_UNPOPULATED (1U << 2)
#endif

#define PS 4096UL
#define CHUNK_PAGES 512UL		/* scanner granularity: 2 MiB */
#define CHUNK (CHUNK_PAGES * PS)
#define STACK_SZ (8UL << 20)
#define MAPSBUF_SZ (16UL << 20)
#define FZ_MAX_THREADS 32
#define FZ_PIECE (32UL << 20)
#define FZ_MAX_PIECES (1U << 17)	/* 4 TiB of WP ranges */

typedef uint64_t u64;
typedef uint32_t u32;

enum { M_SYNC, M_FORK, M_UFFD, M_BPF };
static const char *mode_names[] = { "sync", "fork", "uffd", "bpf" };

enum { PH_IDLE, PH_RUNNING, PH_SCAN_DONE, PH_DONE, PH_FAILED };
static const char *phase_names[] = { "idle", "running", "scan_done", "done",
				     "failed" };

struct region {
	u64 start, len, file_off, bit_base;
	u32 kind;
	char name[48];
	void *copybuf;
};

struct stats {
	/* main thread */
	u64 cmd_ns;		/* whole START command (main thread busy) */
	u64 freeze_ns;		/* parse..WP enable, excluding the oracle */
	u64 maps_ns, copy_ns, oracle_ns, register_ns, wp_ns, fork_ns;
	u64 release_ns;		/* bpf link destroy (scanner thread) */
	/* background */
	u64 total_ns;		/* freeze start .. image durable */
	u64 scan_ns, sync_ns;
	u64 wp_pages, copy_bytes, image_len;
	u64 scanned_pages, skipped_captured, nonresident_pages;
	u64 rec_wp, rec_remove, rec_unmap, rec_zero, rec_lost, rec_dup,
	    rec_unknown;
	u64 drops;		/* ring buffer full: pre-image lost */
	u64 uffd_faults, uffd_remove_ev, uffd_unmap_ev, stage_full_spins;
	u64 resolve_errors, bytes_written, max_backlog;
	u32 nregions, nwp, ncopy;
	u64 wp_eagain;			/* uffd WP retried: event in flight */
	u64 resolve_eagain;		/* handler resolve hit EAGAIN: woke instead */
};

struct state {
	volatile int phase;
	volatile int go_seq;		/* futex: scanner work counter */
	volatile int uffd_run;		/* futex: uffd handler active */
	volatile int stop;

	int mode;
	bool verify, noremove, nounpop, nopurge;
	char path[PATH_MAX], oracle[PATH_MAX], exe[PATH_MAX], err[256];
	int img_fd;
	u64 freeze_t0;

	struct region regions[SNAP_MAX_REGIONS];
	u32 nregions;
	u64 total_len, data_off;
	u32 wp_idx[SNAP_MAX_REGIONS];	/* indices of RK_WP regions */
	u32 nwp;
	/* coalesced WP ranges, for registration */
	u64 rng_start[SNAP_MAX_REGIONS], rng_len[SNAP_MAX_REGIONS];
	u32 nrng;

	u64 *bitmap;			/* captured pre-images, per WP page */
	u64 bitmap_bytes;
	char *copyarena;
	u64 copyarena_sz;

	/* bpf */
	struct snap_bpf *skel;
	struct ring_buffer *rb;
	struct bpf_link *link;
	int link_fd;
	void *dummy;

	/* uffd */
	int uffd;
	struct snap_rec_data *stage;
	u64 stage_slots;
	volatile u64 stage_head, stage_tail;

	/* jemalloc decay save/restore */
	unsigned narenas;
	ssize_t saved_dirty[256], saved_muzzy[256];
	bool purge_disabled;

	u64 buf_bytes;

	/* parallel freeze: freeze threads pull 32 MiB pieces of WP ranges */
	int fz_threads;			/* per snapshot (THREADS n) */
	int default_threads;		/* module arg THREADS, default 1 */
	volatile int fz_seq;		/* futex: new freeze work */
	volatile int fz_pending;	/* futex: workers still running */
	volatile u32 fz_next;
	volatile int fz_err;
	u32 npieces;
	u64 piece_start[FZ_MAX_PIECES], piece_len[FZ_MAX_PIECES];

	struct stats st;
};

static struct state *S;			/* set once at load, never written */
static char *mapsbuf;			/* MAP_SHARED */
static char *zero_page;			/* MAP_SHARED, read-only use */
static RedisModuleTimerID timer_id;
static int (*je_mallctl_p)(const char *, void *, size_t *, void *, size_t);

static u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void *shmalloc(size_t sz, bool populate)
{
	void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE |
		       (populate ? MAP_POPULATE : 0), -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

static int futex_wait(volatile int *addr, int val)
{
	return syscall(SYS_futex, addr, FUTEX_WAIT, val, NULL, NULL, 0);
}

static int futex_wake(volatile int *addr)
{
	return syscall(SYS_futex, addr, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
}

static void set_err(const char *what, int err)
{
	snprintf(S->err, sizeof(S->err), "%s: %s", what, strerror(err));
}

/* ------------------------------------------------------------------ */
/* Image writing                                                       */

static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
	const char *p = buf;

	while (len) {
		ssize_t n = pwrite(fd, p, len, off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		p += n;
		off += n;
		len -= n;
	}
	return 0;
}

static inline bool bit_test(u64 i)
{
	return S->bitmap[i >> 6] & (1ULL << (i & 63));
}

static inline void bit_set(u64 i)
{
	S->bitmap[i >> 6] |= 1ULL << (i & 63);
}

/*
 * Write the resident pages of [addr, addr+len) (len <= CHUNK) from live
 * memory to the image at @off.  If @bit_base != ~0, skip pages whose
 * pre-image was already captured.  Returns pages written.
 */
static u64 write_resident(int fd, char *addr, u64 len, u64 off, u64 bit_base)
{
	unsigned char vec[CHUNK_PAGES];
	u64 npages = len / PS, written = 0, i = 0;

	if (mincore(addr, len, vec)) {
		/* ENOMEM: (part of) the range was unmapped after freeze. */
		return 0;
	}
	while (i < npages) {
		u64 j;

		if (!(vec[i] & 1) ||
		    (bit_base != ~0ULL && bit_test(bit_base + i))) {
			if (!(vec[i] & 1))
				S->st.nonresident_pages++;
			else
				S->st.skipped_captured++;
			i++;
			continue;
		}
		for (j = i + 1; j < npages && (vec[j] & 1) &&
		     !(bit_base != ~0ULL && bit_test(bit_base + j)); j++)
			;
		if (pwrite_all(fd, addr + i * PS, (j - i) * PS, off + i * PS) == 0) {
			written += j - i;
			S->st.bytes_written += (j - i) * PS;
		}
		i = j;
	}
	return written;
}

/* Write every region straight from memory (sync, oracle, fork child). */
static int write_all_regions(int fd)
{
	for (u32 r = 0; r < S->nregions; r++) {
		struct region *rg = &S->regions[r];

		for (u64 o = 0; o < rg->len; o += CHUNK) {
			u64 l = rg->len - o < CHUNK ? rg->len - o : CHUNK;

			S->st.scanned_pages +=
				write_resident(fd, (char *)rg->start + o, l,
					       rg->file_off + o, ~0ULL);
		}
	}
	return 0;
}

static int write_header(int fd, bool complete)
{
	char *buf = (char *)S->copyarena + S->copyarena_sz - S->data_off;
	struct snap_img_hdr *h = (struct snap_img_hdr *)buf;
	struct snap_img_region *ir = (struct snap_img_region *)(h + 1);

	memset(buf, 0, S->data_off);
	memcpy(h->magic, SNAP_MAGIC, 8);
	h->nregions = S->nregions;
	h->complete = complete;
	h->data_off = S->data_off;
	h->total_len = S->total_len;
	h->freeze_ns = S->freeze_t0;
	for (u32 r = 0; r < S->nregions; r++) {
		ir[r].start = S->regions[r].start;
		ir[r].len = S->regions[r].len;
		ir[r].file_off = S->regions[r].file_off;
		ir[r].kind = S->regions[r].kind;
		memcpy(ir[r].name, S->regions[r].name, sizeof(ir[r].name));
	}
	return pwrite_all(fd, buf, S->data_off, 0);
}

static int open_image(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -errno;
	if (ftruncate(fd, S->data_off + S->total_len)) {
		int e = -errno;

		close(fd);
		return e;
	}
	return fd;
}

/* ------------------------------------------------------------------ */
/* /proc/self/maps                                                     */

static int read_maps(size_t *lenp)
{
	int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
	size_t len = 0;

	if (fd < 0)
		return -errno;
	for (;;) {
		ssize_t n = read(fd, mapsbuf + len, MAPSBUF_SZ - 1 - len);

		if (n < 0) {
			int e = -errno;

			close(fd);
			return e;
		}
		if (n == 0)
			break;
		len += n;
		if (len >= MAPSBUF_SZ - 1) {
			close(fd);
			return -E2BIG;
		}
	}
	close(fd);
	mapsbuf[len] = 0;
	*lenp = len;
	return 0;
}

/*
 * Build the region table.  Only private writable mappings: anonymous ones
 * (incl. [heap] and [anon:...]) are write-protected and streamed, the
 * executable's file-backed .data is copied at freeze.  Our own state,
 * buffers and thread stacks are MAP_SHARED (rw-s) and thus excluded; the
 * bpf link's dummy page is excluded by address.
 */
static int parse_regions(void)
{
	size_t len;
	char *p, *end;
	u64 off, bits = 0;
	int ret = read_maps(&len);

	if (ret)
		return ret;
	S->nregions = S->nwp = S->nrng = 0;
	p = mapsbuf;
	end = mapsbuf + len;
	while (p < end) {
		char *nl = memchr(p, '\n', end - p), *q, *path;
		unsigned long a, b;
		char perms[5];
		struct region *rg;
		u32 kind;
		int consumed = 0;

		if (!nl)
			nl = end;
		*nl = 0;
		if (sscanf(p, "%lx-%lx %4s %*s %*s %*s %n", &a, &b, perms,
			   &consumed) < 3)
			goto next;
		path = p + consumed;
		while (*path == ' ')
			path++;
		if (strcmp(perms, "rw-p"))
			goto next;
		if (*path == 0 || !strcmp(path, "[heap]") ||
		    !strncmp(path, "[anon:", 6))
			kind = RK_WP;
		else if (!strcmp(path, S->exe))
			kind = RK_COPY;
		else
			goto next;
		if (S->dummy && a <= (unsigned long)S->dummy &&
		    (unsigned long)S->dummy < b)
			goto next;
		if (S->nregions == SNAP_MAX_REGIONS)
			return -E2BIG;
		rg = &S->regions[S->nregions];
		rg->start = a;
		rg->len = b - a;
		rg->kind = kind;
		rg->copybuf = NULL;
		q = *path ? path : "[anon]";
		snprintf(rg->name, sizeof(rg->name), "%s",
			 strrchr(q, '/') ? strrchr(q, '/') + 1 : q);
		if (kind == RK_WP) {
			rg->bit_base = bits;
			bits += rg->len / PS;
			S->wp_idx[S->nwp++] = S->nregions;
			/* coalesce adjacent WP mappings for registration */
			if (S->nrng && S->rng_start[S->nrng - 1] +
					       S->rng_len[S->nrng - 1] == a) {
				S->rng_len[S->nrng - 1] += b - a;
			} else {
				S->rng_start[S->nrng] = a;
				S->rng_len[S->nrng] = b - a;
				S->nrng++;
			}
		}
		S->nregions++;
next:
		p = nl + 1;
	}

	/* image layout */
	S->data_off = (sizeof(struct snap_img_hdr) +
		       S->nregions * sizeof(struct snap_img_region) + PS - 1) &
		      ~(PS - 1);
	off = 0;
	S->st.copy_bytes = S->st.wp_pages = 0;
	for (u32 r = 0; r < S->nregions; r++) {
		S->regions[r].file_off = S->data_off + off;
		off += S->regions[r].len;
		if (S->regions[r].kind == RK_COPY)
			S->st.copy_bytes += S->regions[r].len;
		else
			S->st.wp_pages += S->regions[r].len / PS;
	}
	S->total_len = off;
	S->st.image_len = S->data_off + off;
	S->st.nregions = S->nregions;
	S->st.nwp = S->nwp;
	S->st.ncopy = S->nregions - S->nwp;

	/* bitmap */
	if (S->bitmap)
		munmap(S->bitmap, S->bitmap_bytes);
	S->bitmap_bytes = ((bits + 63) / 64 * 8 + PS - 1) & ~(PS - 1);
	if (!S->bitmap_bytes)
		S->bitmap_bytes = PS;
	S->bitmap = shmalloc(S->bitmap_bytes, true);
	if (!S->bitmap)
		return -ENOMEM;

	/* copy arena: .data copies + header scratch */
	if (S->copyarena)
		munmap(S->copyarena, S->copyarena_sz);
	S->copyarena_sz = S->st.copy_bytes + S->data_off;
	S->copyarena = shmalloc(S->copyarena_sz, true);
	if (!S->copyarena)
		return -ENOMEM;
	off = 0;
	for (u32 r = 0; r < S->nregions; r++)
		if (S->regions[r].kind == RK_COPY) {
			S->regions[r].copybuf = S->copyarena + off;
			off += S->regions[r].len;
		}
	return 0;
}

/* Region lookup for a captured page: binary search over WP regions. */
static struct region *find_wp(u64 addr)
{
	int lo = 0, hi = (int)S->nwp - 1;

	while (lo <= hi) {
		int mid = (lo + hi) / 2;
		struct region *rg = &S->regions[S->wp_idx[mid]];

		if (addr < rg->start)
			hi = mid - 1;
		else if (addr >= rg->start + rg->len)
			lo = mid + 1;
		else
			return rg;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Captured pre-images                                                 */

static void apply_rec(const struct snap_rec *h, const void *data)
{
	struct region *rg = find_wp(h->addr);
	u64 idx, off;

	switch (h->src) {
	case SRC_WP: S->st.rec_wp++; break;
	case SRC_REMOVE: S->st.rec_remove++; break;
	case SRC_UNMAP: S->st.rec_unmap++; break;
	}
	if (!rg) {
		S->st.rec_unknown++;
		return;
	}
	idx = rg->bit_base + (h->addr - rg->start) / PS;
	if (bit_test(idx)) {
		/* first capture wins: later ones see post-freeze data */
		S->st.rec_dup++;
		return;
	}
	bit_set(idx);
	off = rg->file_off + (h->addr - rg->start);
	if (h->kind == REC_DATA) {
		pwrite_all(S->img_fd, data, PS, off);
		S->st.bytes_written += PS;
	} else if (h->kind == REC_ZERO) {
		S->st.rec_zero++;
		pwrite_all(S->img_fd, zero_page, PS, off);
	} else {
		S->st.rec_lost++;
	}
}

static int rb_cb(void *ctx, void *data, size_t sz)
{
	const struct snap_rec *h = data;

	apply_rec(h, sz >= sizeof(struct snap_rec_data) ?
		  ((struct snap_rec_data *)data)->data : NULL);
	return 0;
}

static void drain(void)
{
	if (S->mode == M_BPF) {
		u64 backlog = ring__avail_data_size(ring_buffer__ring(S->rb, 0));

		if (backlog > S->st.max_backlog)
			S->st.max_backlog = backlog;
		ring_buffer__consume(S->rb);
	} else {
		u64 head = __atomic_load_n(&S->stage_head, __ATOMIC_ACQUIRE);
		u64 tail = S->stage_tail;

		if ((head - tail) * sizeof(struct snap_rec_data) >
		    S->st.max_backlog)
			S->st.max_backlog =
				(head - tail) * sizeof(struct snap_rec_data);
		for (; tail < head; tail++) {
			struct snap_rec_data *r =
				&S->stage[tail % S->stage_slots];

			apply_rec(&r->hdr, r->data);
		}
		__atomic_store_n(&S->stage_tail, tail, __ATOMIC_RELEASE);
	}
}

/* ------------------------------------------------------------------ */
/* Write protection                                                    */

static int bpf_wp(u64 start, u64 len, bool enable)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.link_fault_cmd.link_fd = S->link_fd;
	attr.link_fault_cmd.flags = enable ? BPF_FAULT_WP_ENABLE : 0;
	attr.link_fault_cmd.start = start;
	attr.link_fault_cmd.len = len;
	return syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &attr, sizeof(attr)) ?
	       -errno : 0;
}

static int uffd_wp(u64 start, u64 len, bool enable)
{
	struct uffdio_writeprotect wp = {
		.range = { .start = start, .len = len },
		.mode = enable ? UFFDIO_WRITEPROTECT_MODE_WP : 0,
	};

	return ioctl(S->uffd, UFFDIO_WRITEPROTECT, &wp) ? -errno : 0;
}

/*
 * UFFDIO_WRITEPROTECT fails with EAGAIN, before changing anything, while
 * a non-cooperative event (here: the REMOVE event of an MADV_DONTNEED in
 * a registered range) waits for the handler to read it.  The caller is
 * expected to retry.  The handler thread reads events independently of
 * the protecting threads, so the window ends.
 */
#define WP_EAGAIN_MAX	100000

/*
 * Handler: un-protect a faulting page and wake the faulter.  This can hit
 * EAGAIN too: the madvise() caller decrements mmap_changing only after we
 * have read its REMOVE event.  We cannot wait for that here (we are the
 * reader), and a failed resolve wakes no one, so wake the faulter without
 * un-protecting: its write faults again, and that fault reaches us as a
 * new message (in capture mode the page is copied again; it has not been
 * written, so the copy is the same).
 */
static void uffd_resolve(u64 addr)
{
	struct uffdio_range r = { .start = addr, .len = PS };

	if (uffd_wp(addr, PS, false) != -EAGAIN)
		return;
	S->st.resolve_eagain++;
	ioctl(S->uffd, UFFDIO_WAKE, &r);
}

static int wp_range(u64 start, u64 len, bool enable)
{
	int ret, tries = 0;

	if (S->mode == M_BPF)
		return bpf_wp(start, len, enable);
	while ((ret = uffd_wp(start, len, enable)) == -EAGAIN &&
	       ++tries < WP_EAGAIN_MAX) {
		__atomic_add_fetch(&S->st.wp_eagain, 1, __ATOMIC_RELAXED);
		sched_yield();
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* Scanner thread                                                      */

static void scan(void)
{
	u64 t0 = now_ns();

	/* .data copies taken at freeze */
	for (u32 r = 0; r < S->nregions; r++)
		if (S->regions[r].kind == RK_COPY)
			pwrite_all(S->img_fd, S->regions[r].copybuf,
				   S->regions[r].len, S->regions[r].file_off);

	for (u32 w = 0; w < S->nwp; w++) {
		struct region *rg = &S->regions[S->wp_idx[w]];

		for (u64 o = 0; o < rg->len; o += CHUNK) {
			u64 l = rg->len - o < CHUNK ? rg->len - o : CHUNK;

			drain();
			S->st.scanned_pages +=
				write_resident(S->img_fd, (char *)rg->start + o,
					       l, rg->file_off + o,
					       rg->bit_base + o / PS);
			if (wp_range(rg->start + o, l, false))
				S->st.resolve_errors++;
		}
	}
	/* Everything is resolved; anything captured is already queued. */
	drain();
	S->st.scan_ns = now_ns() - t0;

	t0 = now_ns();
	fdatasync(S->img_fd);
	write_header(S->img_fd, S->st.rec_lost == 0 && S->st.drops == 0);
	fdatasync(S->img_fd);
	S->st.sync_ns = now_ns() - t0;
	S->st.total_ns = now_ns() - S->freeze_t0;
}

static void *scanner_main(void *arg)
{
	int seen = 0;

	for (;;) {
		while (S->go_seq == seen && !S->stop)
			futex_wait(&S->go_seq, seen);
		if (S->stop)
			return NULL;
		seen = S->go_seq;
		scan();
		/*
		 * Release the link here rather than in the main-thread
		 * teardown: it resets write protection over every registered
		 * range under mmap_write_lock (~25 ms/GiB), which must not
		 * stall the event loop.  The uffd handler thread does the
		 * same for uffd by closing the fd.
		 */
		if (S->mode == M_BPF && S->link) {
			u64 t0 = now_ns();

			bpf_link__destroy(S->link);
			S->link = NULL;
			S->link_fd = -1;
			S->st.release_ns = now_ns() - t0;
		}
		__atomic_store_n(&S->phase, PH_SCAN_DONE, __ATOMIC_RELEASE);
	}
}

/* ------------------------------------------------------------------ */
/* uffd handler thread                                                 */

static void uffd_handle(void)
{
	struct uffd_msg msgs[64];
	struct pollfd pfd = { .fd = S->uffd, .events = POLLIN };

	while (S->uffd_run && !S->stop) {
		ssize_t n;

		if (poll(&pfd, 1, 50) <= 0)
			continue;
		n = read(S->uffd, msgs, sizeof(msgs));
		if (n <= 0)
			continue;
		for (int i = 0; i < n / (ssize_t)sizeof(msgs[0]); i++) {
			struct uffd_msg *m = &msgs[i];

			if (m->event == UFFD_EVENT_PAGEFAULT) {
				u64 addr = m->arg.pagefault.address & ~(PS - 1);
				u64 head = S->stage_head;
				struct snap_rec_data *r;

				while (head - __atomic_load_n(&S->stage_tail,
							      __ATOMIC_ACQUIRE) >=
				       S->stage_slots) {
					S->st.stage_full_spins++;
					sched_yield();
				}
				r = &S->stage[head % S->stage_slots];
				r->hdr.addr = addr;
				r->hdr.kind = REC_DATA;
				r->hdr.src = SRC_WP;
				memcpy(r->data, (void *)addr, PS);
				__atomic_store_n(&S->stage_head, head + 1,
						 __ATOMIC_RELEASE);
				S->st.uffd_faults++;
				uffd_resolve(addr);	/* wakes */
			} else if (m->event == UFFD_EVENT_REMOVE) {
				/*
				 * The madvise() caller resumed when we read
				 * this; the pages may already be gone.
				 */
				S->st.uffd_remove_ev++;
			} else if (m->event == UFFD_EVENT_UNMAP) {
				S->st.uffd_unmap_ev++;
			}
		}
	}
}

static void *uffd_main(void *arg)
{
	for (;;) {
		while (!S->uffd_run && !S->stop)
			futex_wait(&S->uffd_run, 0);
		if (S->stop)
			return NULL;
		uffd_handle();
		/* Closing unregisters everything and resolves leftovers. */
		close(S->uffd);
		__atomic_store_n(&S->uffd, -1, __ATOMIC_RELEASE);
	}
}

static int spawn_arg(void *(*fn)(void *), void *arg);

static int spawn(void *(*fn)(void *))
{
	return spawn_arg(fn, NULL);
}

static int spawn_arg(void *(*fn)(void *), void *arg)
{
	pthread_attr_t attr;
	pthread_t t;
	void *stk = shmalloc(STACK_SZ, false);
	int ret;

	if (!stk)
		return -ENOMEM;
	pthread_attr_init(&attr);
	pthread_attr_setstack(&attr, stk, STACK_SZ);
	ret = pthread_create(&t, &attr, fn, arg);
	pthread_attr_destroy(&attr);
	if (ret)
		return -ret;
	pthread_detach(t);
	return 0;
}

/* ------------------------------------------------------------------ */
/* jemalloc purging control (uffd cannot save purged pages)            */

static void purge_set(bool disable)
{
	char name[64];
	size_t sz;

	if (!je_mallctl_p)
		return;
	if (disable) {
		ssize_t off = -1;

		sz = sizeof(S->narenas);
		if (je_mallctl_p("arenas.narenas", &S->narenas, &sz, NULL, 0))
			return;
		if (S->narenas > 256)
			S->narenas = 256;
		for (unsigned i = 0; i < S->narenas; i++) {
			sz = sizeof(ssize_t);
			snprintf(name, sizeof(name), "arena.%u.dirty_decay_ms", i);
			if (je_mallctl_p(name, &S->saved_dirty[i], &sz, &off,
					 sizeof(off)))
				S->saved_dirty[i] = INT64_MIN;
			sz = sizeof(ssize_t);
			snprintf(name, sizeof(name), "arena.%u.muzzy_decay_ms", i);
			if (je_mallctl_p(name, &S->saved_muzzy[i], &sz, &off,
					 sizeof(off)))
				S->saved_muzzy[i] = INT64_MIN;
		}
		S->purge_disabled = true;
	} else if (S->purge_disabled) {
		for (unsigned i = 0; i < S->narenas; i++) {
			if (S->saved_dirty[i] != INT64_MIN) {
				snprintf(name, sizeof(name),
					 "arena.%u.dirty_decay_ms", i);
				je_mallctl_p(name, NULL, NULL, &S->saved_dirty[i],
					     sizeof(ssize_t));
			}
			if (S->saved_muzzy[i] != INT64_MIN) {
				snprintf(name, sizeof(name),
					 "arena.%u.muzzy_decay_ms", i);
				je_mallctl_p(name, NULL, NULL, &S->saved_muzzy[i],
					     sizeof(ssize_t));
			}
		}
		S->purge_disabled = false;
	}
}

/* ------------------------------------------------------------------ */
/* Snapshot setup and teardown (main thread)                           */

static void teardown_live(void)
{
	if (S->mode == M_BPF) {
		if (S->link)
			bpf_link__destroy(S->link);	/* resolves leftovers */
		S->link = NULL;
		S->link_fd = -1;
		if (S->dummy)
			munmap(S->dummy, PS);
		S->dummy = NULL;
		{
			/* account drops */
			int ncpu = libbpf_num_possible_cpus();
			u64 vals[512] = { 0 };
			u32 k = CTR_DROP;

			if (ncpu > 0 && ncpu <= 512 &&
			    !bpf_map_lookup_elem(bpf_map__fd(S->skel->maps.ctrs),
						 &k, vals))
				for (int i = 0; i < ncpu; i++)
					S->st.drops += vals[i];
		}
	} else if (S->mode == M_UFFD) {
		/* The handler thread closes the uffd within one poll period. */
		S->uffd_run = 0;
	}
	purge_set(false);
}

static int reset_bpf_ctrs(void)
{
	int ncpu = libbpf_num_possible_cpus();
	u64 zeros[512] = { 0 };

	if (ncpu <= 0 || ncpu > 512)
		return -EINVAL;
	for (u32 k = 0; k < CTR_MAX; k++)
		bpf_map_update_elem(bpf_map__fd(S->skel->maps.ctrs), &k, zeros,
				    0);
	return 0;
}

/* Everything that may allocate happens here, before the freeze. */
static int prepare_live(void)
{
	if (S->mode == M_BPF) {
		unsigned flags = BPF_FAULT_FLAG_WP;

		if (!S->nounpop)
			flags |= BPF_FAULT_FLAG_WP_UNPOPULATED;
		ring_buffer__consume(S->rb);	/* stale records */
		reset_bpf_ctrs();
		S->dummy = mmap(NULL, PS, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (S->dummy == MAP_FAILED) {
			S->dummy = NULL;
			return -errno;
		}
		S->link = bpf_map__attach_fault_ops(
			S->noremove ? S->skel->maps.snap_ops_noremove :
				      S->skel->maps.snap_ops,
			S->dummy, PS, flags);
		if (!S->link)
			return -errno;
		S->link_fd = bpf_link__fd(S->link);
	} else {
		struct uffdio_api api = {
			.api = UFFD_API,
			.features = UFFD_FEATURE_PAGEFAULT_FLAG_WP |
				    UFFD_FEATURE_EVENT_REMOVE |
				    UFFD_FEATURE_EVENT_UNMAP,
		};

		int fd;

		if (!S->nounpop)
			api.features |= UFFD_FEATURE_WP_UNPOPULATED;
		/* wait for the previous snapshot's handler to wind down */
		for (int i = 0; __atomic_load_n(&S->uffd, __ATOMIC_ACQUIRE) >= 0;
		     i++) {
			if (i > 1000)
				return -EBUSY;
			usleep(1000);
		}
		fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
		if (fd < 0)
			return -errno;
		if (ioctl(fd, UFFDIO_API, &api)) {
			int e = -errno;

			close(fd);
			return e;
		}
		S->uffd = fd;
		S->stage_head = S->stage_tail = 0;
		S->uffd_run = 1;
		futex_wake(&S->uffd_run);
	}
	return 0;
}

/* Parallel freeze: protect pieces until none are left. */
static void fz_work(void)
{
	for (;;) {
		u32 i = __atomic_fetch_add(&S->fz_next, 1, __ATOMIC_RELAXED);
		int ret;

		if (i >= S->npieces)
			return;
		ret = wp_range(S->piece_start[i], S->piece_len[i], true);
		if (ret)
			S->fz_err = ret;
	}
}

static void *fz_main(void *arg)
{
	int seen = 0;

	for (;;) {
		while (S->fz_seq == seen && !S->stop)
			futex_wait(&S->fz_seq, seen);
		if (S->stop)
			return NULL;
		seen = S->fz_seq;
		/* only the first fz_threads workers take part */
		if ((long)arg < S->fz_threads) {
			fz_work();
			if (__atomic_sub_fetch(&S->fz_pending, 1,
					       __ATOMIC_RELEASE) == 0)
				futex_wake(&S->fz_pending);
		}
	}
}

/* Write-protect S->piece_* on fz_threads threads; wait for completion. */
static void run_pieces(void)
{
	S->fz_err = 0;
	S->fz_next = 0;
	if (S->fz_threads <= 1 || S->npieces < 2) {
		fz_work();
		return;
	}
	S->fz_pending = S->fz_threads;
	__atomic_add_fetch(&S->fz_seq, 1, __ATOMIC_RELEASE);
	futex_wake(&S->fz_seq);
	for (;;) {
		int p = __atomic_load_n(&S->fz_pending, __ATOMIC_ACQUIRE);

		if (!p)
			break;
		futex_wait(&S->fz_pending, p);
	}
}

/* Called inside the freeze: register all WP ranges and protect them. */
static int protect_all(void)
{
	u64 t0 = now_ns();

	for (u32 i = 0; i < S->nrng; i++) {
		int ret;

		if (S->mode == M_BPF) {
			ret = bpf_link__fault_register(S->link_fd,
						       S->rng_start[i],
						       S->rng_len[i]);
		} else {
			struct uffdio_register reg = {
				.range = { .start = S->rng_start[i],
					   .len = S->rng_len[i] },
				.mode = UFFDIO_REGISTER_MODE_WP,
			};

			ret = ioctl(S->uffd, UFFDIO_REGISTER, &reg) ? -errno : 0;
		}
		if (ret) {
			set_err("register", -ret);
			return ret;
		}
	}
	S->st.register_ns = now_ns() - t0;

	t0 = now_ns();
	S->npieces = 0;
	for (u32 i = 0; i < S->nrng; i++)
		for (u64 o = 0; o < S->rng_len[i]; o += FZ_PIECE) {
			if (S->npieces == FZ_MAX_PIECES) {
				set_err("write-protect", E2BIG);
				return -E2BIG;
			}
			S->piece_start[S->npieces] = S->rng_start[i] + o;
			S->piece_len[S->npieces] = S->rng_len[i] - o < FZ_PIECE ?
						   S->rng_len[i] - o : FZ_PIECE;
			S->npieces++;
		}
	run_pieces();
	S->st.wp_ns = now_ns() - t0;
	if (S->fz_err) {
		set_err("write-protect", -S->fz_err);
		return S->fz_err;
	}
	return 0;
}

static int oracle_dump(void)
{
	u64 t0 = now_ns();
	int fd = open_image(S->oracle);

	if (fd < 0) {
		set_err("open oracle", -fd);
		return fd;
	}
	write_all_regions(fd);
	write_header(fd, true);
	fdatasync(fd);
	close(fd);
	S->st.oracle_ns = now_ns() - t0;
	S->st.scanned_pages = 0;	/* oracle pages are not the scan */
	S->st.nonresident_pages = 0;
	S->st.bytes_written = 0;
	return 0;
}

static void fork_done(int exitcode, int bysignal, void *ud)
{
	S->st.total_ns = now_ns() - S->freeze_t0;
	S->phase = exitcode == 0 && !bysignal ? PH_DONE : PH_FAILED;
	if (S->phase == PH_FAILED)
		snprintf(S->err, sizeof(S->err), "child exit %d signal %d",
			 exitcode, bysignal);
}

static int timer_cb_arm(RedisModuleCtx *ctx);

static void timer_cb(RedisModuleCtx *ctx, void *data)
{
	timer_id = 0;
	if (S->phase == PH_SCAN_DONE) {
		teardown_live();
		close(S->img_fd);
		S->img_fd = -1;
		S->phase = (S->st.rec_lost || S->st.drops) ? PH_FAILED : PH_DONE;
		if (S->phase == PH_FAILED)
			snprintf(S->err, sizeof(S->err),
				 "pre-images lost: %llu lost, %llu dropped",
				 (unsigned long long)S->st.rec_lost,
				 (unsigned long long)S->st.drops);
		RedisModule_Log(ctx, "notice",
			"livesnap %s done: total %.1f ms, wp %llu pages, "
			"captured wp %llu rm %llu unmap %llu dup %llu drops %llu",
			mode_names[S->mode], S->st.total_ns / 1e6,
			(unsigned long long)S->st.wp_pages,
			(unsigned long long)S->st.rec_wp,
			(unsigned long long)S->st.rec_remove,
			(unsigned long long)S->st.rec_unmap,
			(unsigned long long)S->st.rec_dup,
			(unsigned long long)S->st.drops);
		return;
	}
	if (S->phase == PH_RUNNING)
		timer_cb_arm(ctx);
}

static int timer_cb_arm(RedisModuleCtx *ctx)
{
	timer_id = RedisModule_CreateTimer(ctx, 2, timer_cb, NULL);
	return 0;
}

static int start_cmd(RedisModuleCtx *ctx, RedisModuleString **argv, int argc)
{
	const char *m;
	u64 t_cmd = now_ns(), t0;
	int ret;

	if (S->phase == PH_RUNNING || S->phase == PH_SCAN_DONE)
		return RedisModule_ReplyWithError(ctx, "ERR snapshot in progress");
	if (argc < 4)
		return RedisModule_WrongArity(ctx);

	m = RedisModule_StringPtrLen(argv[2], NULL);
	S->mode = -1;
	for (int i = 0; i < 4; i++)
		if (!strcasecmp(m, mode_names[i]))
			S->mode = i;
	if (S->mode < 0)
		return RedisModule_ReplyWithError(ctx, "ERR unknown mode");
	snprintf(S->path, sizeof(S->path), "%s",
		 RedisModule_StringPtrLen(argv[3], NULL));
	S->verify = S->noremove = S->nounpop = S->nopurge = false;
	S->fz_threads = S->default_threads;
	for (int i = 4; i < argc; i++) {
		const char *o = RedisModule_StringPtrLen(argv[i], NULL);

		if (!strcasecmp(o, "VERIFY") && i + 1 < argc) {
			S->verify = true;
			snprintf(S->oracle, sizeof(S->oracle), "%s",
				 RedisModule_StringPtrLen(argv[++i], NULL));
		} else if (!strcasecmp(o, "NOREMOVE")) {
			S->noremove = true;
		} else if (!strcasecmp(o, "NOUNPOP")) {
			S->nounpop = true;
		} else if (!strcasecmp(o, "NOPURGE")) {
			S->nopurge = true;
		} else if (!strcasecmp(o, "THREADS") && i + 1 < argc) {
			long long n;

			if (RedisModule_StringToLongLong(argv[++i], &n) ==
			    REDISMODULE_ERR || n < 1 || n > FZ_MAX_THREADS)
				return RedisModule_ReplyWithError(ctx,
					"ERR THREADS must be 1..32");
			S->fz_threads = n;
		} else {
			return RedisModule_ReplyWithError(ctx, "ERR bad option");
		}
	}
	if (S->mode == M_FORK && S->verify)
		return RedisModule_ReplyWithError(ctx,
			"ERR VERIFY needs uffd or bpf");

	memset(&S->st, 0, sizeof(S->st));
	S->err[0] = 0;
	S->img_fd = -1;
	unlink(S->path);
	if (S->verify)
		unlink(S->oracle);

	/* --- prepare (may allocate) --- */
	if (S->mode == M_UFFD || (S->mode == M_BPF && S->nopurge))
		purge_set(true);
	if (S->mode == M_UFFD || S->mode == M_BPF) {
		ret = prepare_live();
		if (ret) {
			set_err("prepare", -ret);
			goto fail;
		}
	}

	/* --- freeze: nothing below may write to snapshotted memory --- */
	S->freeze_t0 = t0 = now_ns();
	ret = parse_regions();
	if (ret) {
		set_err("parse maps", -ret);
		goto fail;
	}
	S->st.maps_ns = now_ns() - t0;

	if (S->mode == M_SYNC) {
		S->img_fd = open_image(S->path);
		if (S->img_fd < 0) {
			set_err("open image", -S->img_fd);
			goto fail;
		}
		write_all_regions(S->img_fd);
		write_header(S->img_fd, true);
		fdatasync(S->img_fd);
		close(S->img_fd);
		S->img_fd = -1;
		S->st.freeze_ns = S->st.total_ns = now_ns() - S->freeze_t0;
		S->phase = PH_DONE;
		goto reply;
	}

	if (S->mode == M_FORK) {
		int pid;

		t0 = now_ns();
		pid = RedisModule_Fork(fork_done, NULL);
		if (pid == 0) {
			int fd = open_image(S->path);

			if (fd < 0)
				RedisModule_ExitFromChild(1);
			write_all_regions(fd);
			write_header(fd, true);
			fdatasync(fd);
			close(fd);
			RedisModule_ExitFromChild(0);
		}
		if (pid < 0) {
			set_err("fork", errno);
			goto fail;
		}
		S->st.fork_ns = now_ns() - t0;
		S->st.freeze_ns = now_ns() - S->freeze_t0;
		S->phase = PH_RUNNING;
		goto reply;
	}

	/* uffd / bpf */
	t0 = now_ns();
	for (u32 r = 0; r < S->nregions; r++)
		if (S->regions[r].kind == RK_COPY)
			memcpy(S->regions[r].copybuf,
			       (void *)S->regions[r].start, S->regions[r].len);
	S->st.copy_ns = now_ns() - t0;
	S->img_fd = open_image(S->path);
	if (S->img_fd < 0) {
		set_err("open image", -S->img_fd);
		goto fail;
	}
	if (S->verify && oracle_dump())
		goto fail;
	ret = protect_all();
	if (ret)
		goto fail;
	S->st.freeze_ns = now_ns() - S->freeze_t0 - S->st.oracle_ns;

	S->phase = PH_RUNNING;
	__atomic_add_fetch(&S->go_seq, 1, __ATOMIC_RELEASE);
	futex_wake(&S->go_seq);
	timer_cb_arm(ctx);

reply:
	S->st.cmd_ns = now_ns() - t_cmd;
	RedisModule_ReplyWithArray(ctx, 6);
	RedisModule_ReplyWithSimpleString(ctx, "freeze_us");
	RedisModule_ReplyWithLongLong(ctx, S->st.freeze_ns / 1000);
	RedisModule_ReplyWithSimpleString(ctx, "cmd_us");
	RedisModule_ReplyWithLongLong(ctx, S->st.cmd_ns / 1000);
	RedisModule_ReplyWithSimpleString(ctx, "phase");
	RedisModule_ReplyWithSimpleString(ctx, phase_names[S->phase]);
	return REDISMODULE_OK;

fail:
	if (S->mode == M_UFFD || S->mode == M_BPF)
		teardown_live();
	else
		purge_set(false);
	if (S->img_fd >= 0)
		close(S->img_fd);
	S->img_fd = -1;
	S->phase = PH_FAILED;
	return RedisModule_ReplyWithError(ctx, S->err[0] ? S->err :
					  "ERR livesnap failed");
}

static int status_cmd(RedisModuleCtx *ctx)
{
	struct stats *s = &S->st;
	struct { const char *k; u64 v; } kv[] = {
		{ "cmd_us", s->cmd_ns / 1000 },
		{ "freeze_us", s->freeze_ns / 1000 },
		{ "maps_us", s->maps_ns / 1000 },
		{ "copy_us", s->copy_ns / 1000 },
		{ "oracle_us", s->oracle_ns / 1000 },
		{ "register_us", s->register_ns / 1000 },
		{ "wp_us", s->wp_ns / 1000 },
		{ "release_us", s->release_ns / 1000 },
		{ "freeze_threads", (u64)S->fz_threads },
		{ "fork_us", s->fork_ns / 1000 },
		{ "total_us", s->total_ns / 1000 },
		{ "scan_us", s->scan_ns / 1000 },
		{ "sync_us", s->sync_ns / 1000 },
		{ "wp_pages", s->wp_pages },
		{ "copy_bytes", s->copy_bytes },
		{ "image_len", s->image_len },
		{ "regions", s->nregions },
		{ "wp_regions", s->nwp },
		{ "wp_ranges", S->nrng },
		{ "scanned_pages", s->scanned_pages },
		{ "skipped_captured", s->skipped_captured },
		{ "nonresident_pages", s->nonresident_pages },
		{ "rec_wp", s->rec_wp },
		{ "rec_remove", s->rec_remove },
		{ "rec_unmap", s->rec_unmap },
		{ "rec_zero", s->rec_zero },
		{ "rec_lost", s->rec_lost },
		{ "rec_dup", s->rec_dup },
		{ "rec_unknown", s->rec_unknown },
		{ "drops", s->drops },
		{ "uffd_faults", s->uffd_faults },
		{ "uffd_remove_events", s->uffd_remove_ev },
		{ "uffd_unmap_events", s->uffd_unmap_ev },
		{ "stage_full_spins", s->stage_full_spins },
		{ "resolve_errors", s->resolve_errors },
		{ "bytes_written", s->bytes_written },
		{ "max_backlog", s->max_backlog },
		{ "wp_eagain", s->wp_eagain },
		{ "resolve_eagain", s->resolve_eagain },
	};
	int n = sizeof(kv) / sizeof(kv[0]);

	RedisModule_ReplyWithArray(ctx, 2 * n + 6);
	RedisModule_ReplyWithSimpleString(ctx, "phase");
	RedisModule_ReplyWithSimpleString(ctx, phase_names[S->phase]);
	RedisModule_ReplyWithSimpleString(ctx, "mode");
	RedisModule_ReplyWithSimpleString(ctx, S->mode >= 0 && S->mode < 4 ?
					  mode_names[S->mode] : "none");
	RedisModule_ReplyWithSimpleString(ctx, "error");
	RedisModule_ReplyWithSimpleString(ctx, S->err[0] ? S->err : "");
	for (int i = 0; i < n; i++) {
		RedisModule_ReplyWithSimpleString(ctx, kv[i].k);
		RedisModule_ReplyWithLongLong(ctx, (long long)kv[i].v);
	}
	return REDISMODULE_OK;
}

static int livesnap_cmd(RedisModuleCtx *ctx, RedisModuleString **argv,
			int argc)
{
	const char *sub;

	if (argc < 2)
		return RedisModule_WrongArity(ctx);
	sub = RedisModule_StringPtrLen(argv[1], NULL);
	if (!strcasecmp(sub, "START"))
		return start_cmd(ctx, argv, argc);
	if (!strcasecmp(sub, "STATUS"))
		return status_cmd(ctx);
	return RedisModule_ReplyWithError(ctx, "ERR unknown subcommand");
}

/*
 * Keep our big buffers out of fork(): libbpf maps the ring buffer with
 * vm_insert_page (VM_MIXEDMAP), so fork() would copy its page tables, which
 * would inflate the fork/RDB baselines.  Children never use these.
 */
static void dontfork_buffers(RedisModuleCtx *ctx)
{
	size_t len;
	char *p, *end;
	u64 bytes = 0;

	madvise(S->stage, S->stage_slots * sizeof(struct snap_rec_data),
		MADV_DONTFORK);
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

int RedisModule_OnLoad(RedisModuleCtx *ctx, RedisModuleString **argv,
		       int argc)
{
	long long buf_mb = 1024, threads = 1;
	ssize_t n;
	int err;

	if (RedisModule_Init(ctx, "livesnap", 1, REDISMODULE_APIVER_1) ==
	    REDISMODULE_ERR)
		return REDISMODULE_ERR;
	for (int i = 0; i + 1 < argc; i += 2) {
		const char *k = RedisModule_StringPtrLen(argv[i], NULL);

		if (!strcasecmp(k, "BUF"))
			RedisModule_StringToLongLong(argv[i + 1], &buf_mb);
		else if (!strcasecmp(k, "THREADS"))
			RedisModule_StringToLongLong(argv[i + 1], &threads);
	}

	S = shmalloc(sizeof(*S), true);
	mapsbuf = shmalloc(MAPSBUF_SZ, true);
	zero_page = shmalloc(PS, true);
	if (!S || !mapsbuf || !zero_page)
		return REDISMODULE_ERR;
	S->mode = -1;
	S->uffd = -1;
	S->img_fd = -1;
	S->link_fd = -1;
	S->buf_bytes = (u64)buf_mb << 20;
	S->default_threads = threads < 1 ? 1 : threads > FZ_MAX_THREADS ?
			     FZ_MAX_THREADS : threads;
	n = readlink("/proc/self/exe", S->exe, sizeof(S->exe) - 1);
	if (n > 0)
		S->exe[n] = 0;
	je_mallctl_p = dlsym(RTLD_DEFAULT, "je_mallctl");
	if (!je_mallctl_p)
		RedisModule_Log(ctx, "warning",
				"je_mallctl not found: cannot disable purging");

	/* bpf: load once, ring buffer sized from BUF (power of two) */
	S->skel = snap_bpf__open();
	if (!S->skel)
		return REDISMODULE_ERR;
	{
		u64 rb = 1ULL << 20;

		while (rb < S->buf_bytes)
			rb <<= 1;
		bpf_map__set_max_entries(S->skel->maps.ring, rb);
	}
	err = snap_bpf__load(S->skel);
	if (err) {
		RedisModule_Log(ctx, "warning", "bpf load failed: %d", err);
		return REDISMODULE_ERR;
	}
	S->rb = ring_buffer__new(bpf_map__fd(S->skel->maps.ring), rb_cb,
				 NULL, NULL);
	if (!S->rb)
		return REDISMODULE_ERR;

	/* uffd staging ring, same size, populated like the BPF ring */
	S->stage_slots = S->buf_bytes / sizeof(struct snap_rec_data);
	S->stage = shmalloc(S->stage_slots * sizeof(struct snap_rec_data),
			    true);
	if (!S->stage)
		return REDISMODULE_ERR;

	dontfork_buffers(ctx);

	if (spawn(scanner_main) || spawn(uffd_main))
		return REDISMODULE_ERR;
	for (long i = 0; i < FZ_MAX_THREADS; i++)
		if (spawn_arg(fz_main, (void *)i))
			return REDISMODULE_ERR;

	if (RedisModule_CreateCommand(ctx, "livesnap", livesnap_cmd,
				      "admin", 0, 0, 0) == REDISMODULE_ERR)
		return REDISMODULE_ERR;
	RedisModule_Log(ctx, "notice", "livesnap loaded, buffer %llu MiB",
			(unsigned long long)buf_mb);
	return REDISMODULE_OK;
}
