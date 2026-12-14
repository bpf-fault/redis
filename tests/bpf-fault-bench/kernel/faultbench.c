// SPDX-License-Identifier: GPL-2.0-only
/*
 * faultbench SIZE_GIB WRITERS
 *
 * Cost of the first write to a page while a snapshot is in progress, for
 * each way of preserving the page's pre-image:
 *
 *   none   no protection (plain store to a populated page; reference)
 *   fork   a forked child holds the pages: the write takes a COW fault
 *   uffd   UFFDIO_WRITEPROTECT: a handler thread reads the fault, copies the
 *          page into a staging buffer and resolves it (the livesnap uffd path)
 *   bpf    bpf_fault WP: the livesnap snap_wp program copies the page into
 *          a ring buffer in the faulting context (the livesnap bpf path)
 *
 * WRITERS threads each write one byte to every page of their own slice.
 * Reported: wall time / pages = ns per protected-page write, and aggregate
 * faults per second.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "snap_rec.h"
#include "snap.skel.h"

#ifndef BPF_FAULT_FLAG_WP_UNPOPULATED
#define BPF_FAULT_FLAG_WP_UNPOPULATED (1U << 2)
#endif
#define PS 4096UL

static char *base, *stage;
static size_t size, npages;
static int nthr, uffd;
static volatile int stop_handler;
static pthread_barrier_t bar;

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void *writer(void *arg)
{
	long i = (long)arg;
	size_t per = npages / nthr;
	char *p = base + i * per * PS;

	pthread_barrier_wait(&bar);
	for (size_t k = 0; k < per; k++)
		p[k * PS] = 2;
	pthread_barrier_wait(&bar);
	return NULL;
}

static double run_writers(void)
{
	pthread_t t[64];
	double t0;

	pthread_barrier_init(&bar, NULL, nthr + 1);
	for (long i = 0; i < nthr; i++)
		pthread_create(&t[i], NULL, writer, (void *)i);
	pthread_barrier_wait(&bar);
	t0 = now();
	pthread_barrier_wait(&bar);
	t0 = now() - t0;
	for (int i = 0; i < nthr; i++)
		pthread_join(t[i], NULL);
	pthread_barrier_destroy(&bar);
	return t0;
}

static void populate(void)
{
	for (size_t o = 0; o < size; o += PS)
		base[o] = 1;
}

static void report(const char *name, double t)
{
	size_t pages = npages / nthr * nthr;

	printf("%-5s writers %2d  %8.0f ns/page  %6.2f M faults/s  (%.0f ms)\n",
	       name, nthr, t * 1e9 / pages * nthr, pages / t / 1e6, t * 1e3);
	fflush(stdout);
}

/* uffd handler: copy pre-image, then resolve (as livesnap does) */
static void *uffd_handler(void *arg)
{
	size_t slot = 0;

	(void)arg;
	while (!stop_handler) {
		struct pollfd pfd = { .fd = uffd, .events = POLLIN };
		struct uffd_msg msg[64];
		ssize_t n;

		if (poll(&pfd, 1, 10) <= 0)
			continue;
		n = read(uffd, msg, sizeof(msg));
		if (n <= 0)
			continue;
		for (ssize_t m = 0; m < n / (ssize_t)sizeof(msg[0]); m++) {
			unsigned long a;
			struct uffdio_writeprotect wp;

			if (msg[m].event != UFFD_EVENT_PAGEFAULT)
				continue;
			a = msg[m].arg.pagefault.address & ~(PS - 1);
			memcpy(stage + (slot++ % npages) * PS, (void *)a, PS);
			wp.range.start = a;
			wp.range.len = PS;
			wp.mode = 0;
			ioctl(uffd, UFFDIO_WRITEPROTECT, &wp);
		}
	}
	return NULL;
}

int main(int argc, char **argv)
{
	double t;

	if (argc < 3) {
		fprintf(stderr, "usage: %s SIZE_GIB WRITERS\n", argv[0]);
		return 1;
	}
	size = (size_t)(atof(argv[1]) * (1UL << 30)) & ~(PS - 1);
	npages = size / PS;
	nthr = atoi(argv[2]);
	base = mmap(NULL, size, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	stage = mmap(NULL, size, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
	madvise(base, size, MADV_NOHUGEPAGE);
	populate();

	/* none */
	t = run_writers();
	report("none", t);

	/* fork: child keeps the pages shared until killed */
	{
		pid_t p = fork();

		if (p == 0) {
			pause();
			_exit(0);
		}
		usleep(100000);
		t = run_writers();
		report("fork", t);
		kill(p, SIGKILL);
		waitpid(p, NULL, 0);
	}

	/* uffd */
	{
		struct uffdio_api api = { .api = UFFD_API,
			.features = UFFD_FEATURE_PAGEFAULT_FLAG_WP };
		struct uffdio_register reg = {
			.range = { (unsigned long)base, size },
			.mode = UFFDIO_REGISTER_MODE_WP };
		struct uffdio_writeprotect wp = {
			.range = { (unsigned long)base, size },
			.mode = UFFDIO_WRITEPROTECT_MODE_WP };
		pthread_t h;

		uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
		if (uffd < 0 || ioctl(uffd, UFFDIO_API, &api) ||
		    ioctl(uffd, UFFDIO_REGISTER, &reg) ||
		    ioctl(uffd, UFFDIO_WRITEPROTECT, &wp)) {
			perror("uffd");
			return 1;
		}
		stop_handler = 0;
		pthread_create(&h, NULL, uffd_handler, NULL);
		t = run_writers();
		report("uffd", t);
		stop_handler = 1;
		pthread_join(h, NULL);
		close(uffd);
	}

	/* bpf */
	{
		struct snap_bpf *skel = snap_bpf__open();
		struct bpf_link *l;
		union bpf_attr a;
		size_t rb = 1;
		int ncpu = libbpf_num_possible_cpus();
		__u64 vals[512] = { 0 }, drops = 0;
		__u32 k = CTR_DROP;

		while (rb < npages * (sizeof(struct snap_rec_data) + 8) * 5 / 4)
			rb <<= 1;
		bpf_map__set_max_entries(skel->maps.ring, rb);
		if (snap_bpf__load(skel)) {
			fprintf(stderr, "load failed\n");
			return 1;
		}
		l = bpf_map__attach_fault_ops(skel->maps.snap_ops, base, size,
					      BPF_FAULT_FLAG_WP |
					      BPF_FAULT_FLAG_WP_UNPOPULATED);
		if (!l) {
			perror("attach");
			return 1;
		}
		memset(&a, 0, sizeof(a));
		a.link_fault_cmd.link_fd = bpf_link__fd(l);
		a.link_fault_cmd.flags = BPF_FAULT_WP_ENABLE;
		a.link_fault_cmd.start = (unsigned long)base;
		a.link_fault_cmd.len = size;
		if (syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &a, sizeof(a))) {
			perror("wp");
			return 1;
		}
		t = run_writers();
		report("bpf", t);
		if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.ctrs), &k, vals))
			for (int i = 0; i < ncpu && i < 512; i++)
				drops += vals[i];
		if (drops)
			printf("bpf: %llu drops (ring too small)\n",
			       (unsigned long long)drops);
		bpf_link__destroy(l);
		snap_bpf__destroy(skel);
	}
	return 0;
}
