// SPDX-License-Identifier: GPL-2.0-only
/*
 * livesnap backend "uffd": userfaultfd write protection.
 *
 * A handler thread reads write faults on protected pages, copies each
 * page's pre-image into a staging ring and un-protects it; the writer
 * waits for that.  The scanner thread drains the ring into the image.
 *
 * Pages discarded mid-snapshot (MADV_DONTNEED by jemalloc's purging,
 * munmap) are lost: EVENT_REMOVE arrives after the fact.  So the backend
 * does not save discarded pages and the core turns purging off for the
 * snapshot.
 *
 * PRE: in record mode the handler only marks faulting (and removed) pages
 * dirty and un-protects them.  It records and resolves under hlock, which
 * capture() takes to switch modes, so no record-mode resolve can follow a
 * re-protect at the freeze.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "livesnap.h"

struct uffd_state {
	volatile int run;		/* futex: handler active */
	int fd;
	/* staging ring of captured pages, sized from BUF */
	struct snap_rec_data *stage;
	u64 slots;
	volatile u64 head, tail;
	volatile int record;		/* PRE: handler in record mode */
	pthread_mutex_t hlock;		/* PRE: record+resolve vs. capture() */
};

static struct uffd_state *U;		/* MAP_SHARED, set once at load */

static int uffd_wp(u64 start, u64 len, bool enable)
{
	struct uffdio_writeprotect wp = {
		.range = { .start = start, .len = len },
		.mode = enable ? UFFDIO_WRITEPROTECT_MODE_WP : 0,
	};

	return ioctl(U->fd, UFFDIO_WRITEPROTECT, &wp) ? -errno : 0;
}

/*
 * UFFDIO_WRITEPROTECT fails with EAGAIN, before changing anything, while
 * a non-cooperative event (here: the REMOVE event of an MADV_DONTNEED in
 * a registered range) waits for the handler to read it.  The caller is
 * expected to retry.  The handler reads events without blocking on us
 * (the freeze and pre_work do not hold hlock while protecting), so the
 * window ends.
 */
#define WP_EAGAIN_MAX	100000

static int uffd_protect(u64 start, u64 len, bool enable)
{
	int ret, tries = 0;

	while ((ret = uffd_wp(start, len, enable)) == -EAGAIN &&
	       ++tries < WP_EAGAIN_MAX) {
		__atomic_add_fetch(&S->st.wp_eagain, 1, __ATOMIC_RELAXED);
		sched_yield();
	}
	return ret;
}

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
	ioctl(U->fd, UFFDIO_WAKE, &r);
}

/* Copy a page's pre-image into the staging ring (blocks while it is full). */
static void stage_page(u64 addr)
{
	u64 head = U->head;
	struct snap_rec_data *r;

	while (head - __atomic_load_n(&U->tail, __ATOMIC_ACQUIRE) >= U->slots) {
		S->st.stage_full_spins++;
		sched_yield();
	}
	r = &U->stage[head % U->slots];
	r->hdr.addr = addr;
	r->hdr.kind = REC_DATA;
	r->hdr.src = SRC_WP;
	memcpy(r->data, (void *)addr, PS);
	__atomic_store_n(&U->head, head + 1, __ATOMIC_RELEASE);
}

/* PRE record mode: note the page and let the write through. */
static void record_msg(const struct uffd_msg *m)
{
	if (m->event == UFFD_EVENT_PAGEFAULT) {
		u64 a = m->arg.pagefault.address & ~(PS - 1);

		mark_dirty(a);
		S->st.pre_rec_dirty++;
		uffd_resolve(a);
	} else if (m->event == UFFD_EVENT_REMOVE) {
		for (u64 a = m->arg.remove.start; a < m->arg.remove.end; a += PS)
			mark_dirty(a);
	} else if (m->event == UFFD_EVENT_UNMAP) {
		S->st.pre_unmap++;
		mark_suspect(m->arg.remove.start);
	}
}

static void handle_msgs(void)
{
	struct uffd_msg msgs[64];
	struct pollfd pfd = { .fd = U->fd, .events = POLLIN };

	while (U->run && !S->stop) {
		ssize_t n;

		if (poll(&pfd, 1, 50) <= 0)
			continue;
		n = read(U->fd, msgs, sizeof(msgs));
		if (n <= 0)
			continue;
		pthread_mutex_lock(&U->hlock);
		for (int i = 0; i < n / (ssize_t)sizeof(msgs[0]); i++) {
			struct uffd_msg *m = &msgs[i];

			if (U->record) {
				record_msg(m);
				continue;
			}
			if (m->event == UFFD_EVENT_PAGEFAULT) {
				u64 addr = m->arg.pagefault.address & ~(PS - 1);

				stage_page(addr);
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
		pthread_mutex_unlock(&U->hlock);
	}
}

static void *handler_main(void *arg)
{
	for (;;) {
		while (!U->run && !S->stop)
			futex_wait(&U->run, 0);
		if (S->stop)
			return NULL;
		handle_msgs();
		/* Closing unregisters everything and resolves leftovers. */
		close(U->fd);
		__atomic_store_n(&U->fd, -1, __ATOMIC_RELEASE);
	}
}

static int uffd_init(RedisModuleCtx *ctx)
{
	U = shmalloc(sizeof(*U), true);
	if (!U)
		return -ENOMEM;
	U->fd = -1;
	pthread_mutex_init(&U->hlock, NULL);
	U->slots = S->buf_bytes / sizeof(struct snap_rec_data);
	U->stage = shmalloc(U->slots * sizeof(struct snap_rec_data), true);
	if (!U->stage)
		return -ENOMEM;
	/* children (fork, BGSAVE) never use it: keep it out of fork() */
	madvise(U->stage, U->slots * sizeof(struct snap_rec_data), MADV_DONTFORK);
	return spawn(handler_main, NULL);
}

static int uffd_prepare(void)
{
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
	for (int i = 0; __atomic_load_n(&U->fd, __ATOMIC_ACQUIRE) >= 0; i++) {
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
	U->fd = fd;
	U->head = U->tail = 0;
	U->record = S->pre;
	U->run = 1;
	futex_wake(&U->run);
	return 0;
}

static int uffd_register(u64 start, u64 len)
{
	struct uffdio_register reg = {
		.range = { .start = start, .len = len },
		.mode = UFFDIO_REGISTER_MODE_WP,
	};

	return ioctl(U->fd, UFFDIO_REGISTER, &reg) ? -errno : 0;
}

static void uffd_drain(void)
{
	u64 head = __atomic_load_n(&U->head, __ATOMIC_ACQUIRE);
	u64 tail = U->tail;

	if ((head - tail) * sizeof(struct snap_rec_data) > S->st.max_backlog)
		S->st.max_backlog = (head - tail) * sizeof(struct snap_rec_data);
	for (; tail < head; tail++) {
		struct snap_rec_data *r = &U->stage[tail % U->slots];

		apply_rec(&r->hdr, r->data);
	}
	__atomic_store_n(&U->tail, tail, __ATOMIC_RELEASE);
}

static void uffd_teardown(void)
{
	U->record = 0;
	/* The handler thread closes the uffd within one poll period. */
	U->run = 0;
}

static int uffd_capture(void)
{
	pthread_mutex_lock(&U->hlock);
	U->record = 0;
	pthread_mutex_unlock(&U->hlock);
	return 0;
}

/*
 * Only record mode touches the dirty bitmap, and a record-mode resolve must
 * not slip between collecting a page and re-protecting it: lock out the
 * handler while it records.  Not after capture(): the handler may then hold
 * hlock while it waits for room in the ring, which only the scanner frees.
 * capture() does not run concurrently with a pre-protect round.
 */
static void uffd_dirty_begin(void)
{
	if (U->record)
		pthread_mutex_lock(&U->hlock);
}

static void uffd_dirty_end(void)
{
	if (U->record)
		pthread_mutex_unlock(&U->hlock);
}

const struct snap_backend uffd_backend = {
	.name = "uffd",
	.saves_discarded = false,
	.init = uffd_init,
	.prepare = uffd_prepare,
	.register_range = uffd_register,
	.protect = uffd_protect,
	.drain = uffd_drain,
	.teardown = uffd_teardown,
	.capture = uffd_capture,
	.dirty_begin = uffd_dirty_begin,
	.dirty_end = uffd_dirty_end,
};
