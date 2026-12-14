// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap: state and helpers shared by the core (livesnap.c) and the live
 * snapshot backends (backend_*.c).
 */
#ifndef LIVESNAP_H
#define LIVESNAP_H

#include <limits.h>
#include <linux/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "redismodule.h"
#include "snap_rec.h"

#define PS 4096UL
#define CHUNK_PAGES 512UL		/* scanner granularity: 2 MiB */
#define CHUNK (CHUNK_PAGES * PS)
#define MAPSBUF_SZ (16UL << 20)
#define STACK_SZ (8UL << 20)
#define FZ_MAX_THREADS 32
#define FZ_PIECE (32UL << 20)
#define FZ_MAX_PIECES (1U << 17)	/* 4 TiB of WP ranges */
#define FZ_MAX_ERR 4096
#define PRE_STOP_PAGES 256	/* stop pre rounds below this many dirty pages */
#define DIRTY_GAP 8		/* merge dirty runs separated by <= 8 pages */

typedef uint64_t u64;
typedef uint32_t u32;

enum { M_SYNC, M_FORK, M_LIVE };
enum { PH_IDLE, PH_RUNNING, PH_SCAN_DONE, PH_DONE, PH_FAILED, PH_PRE };
enum { TASK_SCAN, TASK_PRE };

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
	u64 release_ns;		/* backend release (scanner thread) */
	/* background */
	u64 total_ns;		/* freeze start .. image durable */
	u64 scan_ns, sync_ns;
	u64 wp_pages, copy_bytes, image_len;
	u64 scanned_pages, skipped_captured, nonresident_pages;
	u64 rec_wp, rec_dup, rec_unknown;
	u64 resolve_errors, bytes_written, max_backlog;
	u32 nregions, nwp, ncopy;
	/* uffd backend */
	u64 uffd_faults, uffd_remove_ev, uffd_unmap_ev, stage_full_spins;
	u64 wp_eagain;		/* WP retried: event in flight */
	u64 resolve_eagain;	/* handler resolve hit EAGAIN: woke instead */
	/* bpf backend */
	u64 rec_remove, rec_unmap, rec_zero, rec_lost;
	u64 drops;		/* ring buffer full: pre-image lost */
	/* PRE */
	u64 start_cmd_ns;	/* START command in PRE mode (main thread) */
	u64 pre_ns, pre_wp_ns, pre_rounds, pre_dirty_pages, pre_rec_dirty;
	u64 pre_unmap, pre_errors, late_dirty;
	u64 wait_ns;		/* pre done .. freeze start (timer latency) */
	u64 flip_ns, reprotect_ns, fz_dirty_pages, fz_pieces, fz_full_ranges,
	    fz_full_pages, fz_fallbacks;
};

/*
 * A live snapshot backend: how pages are write-protected and how their
 * pre-images (contents at freeze time) reach the image.  The core calls
 * init() at load; per snapshot prepare() in START, register_range() and
 * protect() inside the freeze, drain() and protect(.., false) on the
 * scanner thread while it streams the image, and teardown() on the main
 * thread when the snapshot ends or fails.
 */
struct snap_backend {
	const char *name;
	/* pages discarded mid-snapshot are saved; else purging is turned off */
	bool saves_discarded;
	int (*init)(RedisModuleCtx *ctx);
	/* backend START option: true if consumed; NULL resets (may be NULL) */
	bool (*option)(const char *opt);
	/* START, before the freeze: may allocate */
	int (*prepare)(void);
	int (*register_range)(u64 start, u64 len);
	/* (un)protect; called from several threads at once */
	int (*protect)(u64 start, u64 len, bool enable);
	/* apply captured pre-images with apply_rec() (scanner thread) */
	void (*drain)(void);
	/* scanner thread, scan done: release what is slow to (may be NULL) */
	void (*release)(void);
	void (*teardown)(void);
	/*
	 * PRE: the handler starts in record mode (prepare() sees S->pre)
	 * and reports written or discarded pages with mark_dirty() and
	 * mark_suspect().  capture() switches it to capturing pre-images
	 * at the freeze; no record-mode fault may un-protect a page after
	 * that.  dirty_begin()/dirty_end() bracket reading the dirty bitmap:
	 * every record so far is in it, and none is lost meanwhile.
	 */
	int (*capture)(void);
	void (*dirty_begin)(void);
	void (*dirty_end)(void);	/* may be NULL */
};

extern const struct snap_backend uffd_backend;
extern const struct snap_backend bpf_backend;

struct state {
	volatile int phase;
	volatile int go_seq;		/* futex: scanner work counter */
	volatile int stop;

	int mode;
	const struct snap_backend *be;	/* M_LIVE */
	bool verify, nounpop, nopurge;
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
	/* a backend mapping in rw-p memory that is not part of the image */
	u64 exclude_start, exclude_len;

	u64 *bitmap;			/* captured pre-images, per WP page */
	u64 bitmap_bytes;
	char *copyarena;		/* .data copies + header scratch */
	u64 copyarena_sz;

	/* jemalloc decay save/restore */
	unsigned narenas;
	ssize_t saved_dirty[256], saved_muzzy[256];
	bool purge_disabled;

	u64 buf_bytes;			/* BUF: pre-image buffer size */

	/* parallel freeze: freeze threads pull 32 MiB pieces of WP ranges */
	int fz_threads;			/* per snapshot (THREADS n) */
	int default_threads;		/* module arg THREADS, default 1 */
	volatile int fz_seq;		/* futex: new freeze work */
	volatile int fz_pending;	/* futex: workers still running */
	volatile u32 fz_next;
	volatile int fz_err;
	u32 npieces;
	u64 piece_start[FZ_MAX_PIECES], piece_len[FZ_MAX_PIECES];

	/* PRE */
	bool pre;
	int pre_rounds_max;
	volatile int task;		/* TASK_SCAN | TASK_PRE */
	volatile int pre_done;
	bool fz_tolerant;
	volatile u32 fz_nerr;
	u32 fz_err_idx[FZ_MAX_ERR];
	u64 pre_t0, pre_end;
	u32 nprer;			/* ranges registered at START */
	u64 prer_start[SNAP_MAX_REGIONS], prer_len[SNAP_MAX_REGIONS],
	    prer_bit[SNAP_MAX_REGIONS];
	volatile unsigned char prer_suspect[SNAP_MAX_REGIONS];
	u64 *dirty;			/* one bit per page of prer ranges */
	u64 dirty_bytes, dirty_nbits;
	bool full[SNAP_MAX_REGIONS];	/* freeze: fallback, range fully WP'd */
	u32 nfseg;			/* freeze: segments to protect fully */
	u64 fseg_start[2 * SNAP_MAX_REGIONS], fseg_len[2 * SNAP_MAX_REGIONS];

	struct stats st;
};

/*
 * All mutable state lives in MAP_SHARED mappings: they are not part of
 * the snapshot (only rw-p mappings are), so threads that run while the
 * heap is write-protected never fault on it.  Backends keep their own
 * state the same way (shmalloc() at load).
 */
extern struct state *S;			/* set once at load */
extern char *mapsbuf;			/* MAP_SHARED, /proc/self/maps */

u64 now_ns(void);
void *shmalloc(size_t sz, bool populate);
void set_err(const char *what, int err);
int read_maps(size_t *lenp);
int futex_wait(volatile int *addr, int val);
int futex_wake(volatile int *addr);
int spawn(void *(*fn)(void *), void *arg);
/* store a captured pre-image (or what is known about it) in the image */
void apply_rec(const struct snap_rec *h, const void *data);
void mark_dirty(u64 addr);
void mark_suspect(u64 addr);

#endif
