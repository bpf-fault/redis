// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap: memory snapshots of a running Redis, as a module.
 *
 *   LIVESNAP START <sync|fork> <path>
 *   LIVESNAP STATUS
 *
 * The snapshot is a raw image of the process's private writable memory:
 * every anonymous rw-p mapping ([heap], jemalloc extents, thread stacks,
 * the executable's .bss) plus the executable's file-backed .data, taken at
 * a command boundary on the main thread.
 *
 *   sync  stop-the-world: write everything, then reply.
 *   fork  fork a child (RedisModule_Fork) that writes the image (COW).
 *
 * These are the baselines for forkless live snapshot modes, which write
 * the same image format.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "redismodule.h"
#include "snap_rec.h"

#define PS 4096UL
#define CHUNK_PAGES 512UL		/* write granularity: 2 MiB */
#define CHUNK (CHUNK_PAGES * PS)
#define MAPSBUF_SZ (16UL << 20)

typedef uint64_t u64;
typedef uint32_t u32;

enum { M_SYNC, M_FORK };
static const char *mode_names[] = { "sync", "fork" };

enum { PH_IDLE, PH_RUNNING, PH_DONE, PH_FAILED };
static const char *phase_names[] = { "idle", "running", "done", "failed" };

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

static struct state *S;			/* set once at load */
static char *mapsbuf;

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

/*
 * Write the resident pages of [addr, addr+len) (len <= CHUNK) from memory
 * to the image at @off; non-resident pages stay holes (zeroes).  Returns
 * pages written.
 */
static u64 write_resident(int fd, char *addr, u64 len, u64 off)
{
	unsigned char vec[CHUNK_PAGES];
	u64 npages = len / PS, written = 0, i = 0;

	if (mincore(addr, len, vec))
		return 0;
	while (i < npages) {
		u64 j;

		if (!(vec[i] & 1)) {
			S->st.nonresident_pages++;
			i++;
			continue;
		}
		for (j = i + 1; j < npages && (vec[j] & 1); j++)
			;
		if (pwrite_all(fd, addr + i * PS, (j - i) * PS, off + i * PS) == 0) {
			written += j - i;
			S->st.bytes_written += (j - i) * PS;
		}
		i = j;
	}
	return written;
}

/* Write every region straight from memory. */
static int write_all_regions(int fd)
{
	for (u32 r = 0; r < S->nregions; r++) {
		struct region *rg = &S->regions[r];

		for (u64 o = 0; o < rg->len; o += CHUNK) {
			u64 l = rg->len - o < CHUNK ? rg->len - o : CHUNK;

			S->st.scanned_pages +=
				write_resident(fd, (char *)rg->start + o, l,
					       rg->file_off + o);
		}
	}
	return 0;
}

static int write_header(int fd, bool complete)
{
	struct snap_img_hdr *h = (struct snap_img_hdr *)S->hdrbuf;
	struct snap_img_region *ir = (struct snap_img_region *)(h + 1);

	memset(S->hdrbuf, 0, S->data_off);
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
	return pwrite_all(fd, S->hdrbuf, S->data_off, 0);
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
 * Build the region table: private writable mappings only, anonymous ones
 * (incl. [heap] and [anon:...]) and the executable's file-backed .data.
 * Our own state and buffers are MAP_SHARED (rw-s) and thus excluded.
 */
static int parse_regions(void)
{
	size_t len;
	char *p, *end;
	u64 off;
	int ret = read_maps(&len);

	if (ret)
		return ret;
	S->nregions = 0;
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
		if (S->nregions == SNAP_MAX_REGIONS)
			return -E2BIG;
		rg = &S->regions[S->nregions];
		rg->start = a;
		rg->len = b - a;
		rg->kind = kind;
		q = *path ? path : "[anon]";
		snprintf(rg->name, sizeof(rg->name), "%s",
			 strrchr(q, '/') ? strrchr(q, '/') + 1 : q);
		S->nregions++;
next:
		p = nl + 1;
	}

	/* image layout */
	S->data_off = (sizeof(struct snap_img_hdr) +
		       S->nregions * sizeof(struct snap_img_region) + PS - 1) &
		      ~(PS - 1);
	off = 0;
	for (u32 r = 0; r < S->nregions; r++) {
		S->regions[r].file_off = S->data_off + off;
		off += S->regions[r].len;
	}
	S->total_len = off;
	S->st.image_len = S->data_off + off;
	S->st.nregions = S->nregions;

	if (S->hdrbuf)
		munmap(S->hdrbuf, S->hdrbuf_sz);
	S->hdrbuf_sz = S->data_off;
	S->hdrbuf = shmalloc(S->hdrbuf_sz, true);
	return S->hdrbuf ? 0 : -ENOMEM;
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */

static void fork_done(int exitcode, int bysignal, void *ud)
{
	S->st.total_ns = now_ns() - S->freeze_t0;
	S->phase = exitcode == 0 && !bysignal ? PH_DONE : PH_FAILED;
	if (S->phase == PH_FAILED)
		snprintf(S->err, sizeof(S->err), "child exit %d signal %d",
			 exitcode, bysignal);
}

static int start_cmd(RedisModuleCtx *ctx, RedisModuleString **argv, int argc)
{
	const char *m;
	u64 t_cmd = now_ns(), t0;
	int ret, fd;

	if (S->phase == PH_RUNNING)
		return RedisModule_ReplyWithError(ctx, "ERR snapshot in progress");
	if (argc != 4)
		return RedisModule_WrongArity(ctx);

	m = RedisModule_StringPtrLen(argv[2], NULL);
	S->mode = -1;
	for (int i = 0; i < 2; i++)
		if (!strcasecmp(m, mode_names[i]))
			S->mode = i;
	if (S->mode < 0)
		return RedisModule_ReplyWithError(ctx, "ERR unknown mode");
	snprintf(S->path, sizeof(S->path), "%s",
		 RedisModule_StringPtrLen(argv[3], NULL));

	memset(&S->st, 0, sizeof(S->st));
	S->err[0] = 0;
	unlink(S->path);

	/* --- freeze --- */
	S->freeze_t0 = t0 = now_ns();
	ret = parse_regions();
	if (ret) {
		set_err("parse maps", -ret);
		goto fail;
	}
	S->st.maps_ns = now_ns() - t0;

	if (S->mode == M_SYNC) {
		fd = open_image(S->path);
		if (fd < 0) {
			set_err("open image", -fd);
			goto fail;
		}
		write_all_regions(fd);
		write_header(fd, true);
		fdatasync(fd);
		close(fd);
		S->st.freeze_ns = S->st.total_ns = now_ns() - S->freeze_t0;
		S->phase = PH_DONE;
		goto reply;
	}

	t0 = now_ns();
	ret = RedisModule_Fork(fork_done, NULL);
	if (ret == 0) {
		fd = open_image(S->path);
		if (fd < 0)
			RedisModule_ExitFromChild(1);
		write_all_regions(fd);
		write_header(fd, true);
		fdatasync(fd);
		close(fd);
		RedisModule_ExitFromChild(0);
	}
	if (ret < 0) {
		set_err("fork", errno);
		goto fail;
	}
	S->st.fork_ns = now_ns() - t0;
	S->st.freeze_ns = now_ns() - S->freeze_t0;
	S->phase = PH_RUNNING;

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
		{ "fork_us", s->fork_ns / 1000 },
		{ "total_us", s->total_ns / 1000 },
		{ "image_len", s->image_len },
		{ "regions", s->nregions },
		{ "scanned_pages", s->scanned_pages },
		{ "nonresident_pages", s->nonresident_pages },
		{ "bytes_written", s->bytes_written },
	};
	int n = sizeof(kv) / sizeof(kv[0]);

	RedisModule_ReplyWithArray(ctx, 2 * n + 6);
	RedisModule_ReplyWithSimpleString(ctx, "phase");
	RedisModule_ReplyWithSimpleString(ctx, phase_names[S->phase]);
	RedisModule_ReplyWithSimpleString(ctx, "mode");
	RedisModule_ReplyWithSimpleString(ctx, S->mode >= 0 && S->mode < 2 ?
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

int RedisModule_OnLoad(RedisModuleCtx *ctx, RedisModuleString **argv,
		       int argc)
{
	ssize_t n;

	if (RedisModule_Init(ctx, "livesnap", 1, REDISMODULE_APIVER_1) ==
	    REDISMODULE_ERR)
		return REDISMODULE_ERR;
	S = shmalloc(sizeof(*S), true);
	mapsbuf = shmalloc(MAPSBUF_SZ, true);
	if (!S || !mapsbuf)
		return REDISMODULE_ERR;
	S->mode = -1;
	n = readlink("/proc/self/exe", S->exe, sizeof(S->exe) - 1);
	if (n > 0)
		S->exe[n] = 0;

	if (RedisModule_CreateCommand(ctx, "livesnap", livesnap_cmd,
				      "admin", 0, 0, 0) == REDISMODULE_ERR)
		return REDISMODULE_ERR;
	RedisModule_Log(ctx, "notice", "livesnap loaded");
	return REDISMODULE_OK;
}
