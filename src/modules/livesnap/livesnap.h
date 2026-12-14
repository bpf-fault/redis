// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap: state and helpers.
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
#define CHUNK_PAGES 512UL		/* write granularity: 2 MiB */
#define CHUNK (CHUNK_PAGES * PS)
#define MAPSBUF_SZ (16UL << 20)

typedef uint64_t u64;
typedef uint32_t u32;

enum { M_SYNC, M_FORK };
enum { PH_IDLE, PH_RUNNING, PH_DONE, PH_FAILED };

struct region {
	u64 start, len, file_off;
	u32 kind;
	char name[48];
};

struct stats {
	u64 cmd_ns;		/* whole START command (main thread busy) */
	u64 freeze_ns;		/* main-thread stall */
	u64 maps_ns, fork_ns;
	u64 total_ns;		/* freeze start .. image durable */
	u64 image_len, scanned_pages, nonresident_pages, bytes_written;
	u32 nregions;
};

struct state {
	volatile int phase;

	int mode;
	char path[PATH_MAX], exe[PATH_MAX], err[256];
	u64 freeze_t0;

	struct region regions[SNAP_MAX_REGIONS];
	u32 nregions;
	u64 total_len, data_off;
	char *hdrbuf;			/* header + region table */
	u64 hdrbuf_sz;

	struct stats st;
};

extern struct state *S;			/* set once at load */
extern char *mapsbuf;			/* MAP_SHARED, /proc/self/maps */

u64 now_ns(void);
void *shmalloc(size_t sz, bool populate);
void set_err(const char *what, int err);
int read_maps(size_t *lenp);

#endif
