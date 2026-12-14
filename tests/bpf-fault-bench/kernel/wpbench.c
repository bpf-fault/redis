// SPDX-License-Identifier: GPL-2.0-only
/*
 * wpbench SIZE_GIB THREADS...
 *
 * Freeze-cost microbenchmark: how long does it take to make a populated
 * anonymous region of SIZE_GIB copy-on-write / write-protected?
 *
 *   fork      fork() (child exits immediately); time to return in parent
 *   mprotect  mprotect(PROT_READ) of the whole region (reference)
 *   uffd      UFFDIO_REGISTER(WP) + UFFDIO_WRITEPROTECT, split over N threads
 *   bpf       bpf_fault link (WP) + BPF_LINK_FAULT_OPS_CMD WP, split over N
 *   bpf-unpop same with BPF_FAULT_FLAG_WP_UNPOPULATED
 *
 * The region is split into THREADS contiguous slices, each protected by its
 * own thread; reported time is wall clock from release to last completion.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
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
#include "rmtest.skel.h"

#ifndef BPF_FAULT_FLAG_WP_UNPOPULATED
#define BPF_FAULT_FLAG_WP_UNPOPULATED (1U << 2)
#endif
#define PS 4096UL

static char *base;
static size_t size;
static int nthr, uffd, link_fd;
static bool use_bpf;
static pthread_barrier_t bar_start, bar_end;

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int bpf_wp(unsigned long s, unsigned long l, bool en)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.link_fault_cmd.link_fd = link_fd;
	a.link_fault_cmd.flags = en ? BPF_FAULT_WP_ENABLE : 0;
	a.link_fault_cmd.start = s;
	a.link_fault_cmd.len = l;
	return syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &a, sizeof(a));
}

static int uffd_wp(unsigned long s, unsigned long l, bool en)
{
	struct uffdio_writeprotect w = {
		.range = { s, l },
		.mode = en ? UFFDIO_WRITEPROTECT_MODE_WP : 0,
	};

	return ioctl(uffd, UFFDIO_WRITEPROTECT, &w);
}

static void *worker(void *arg)
{
	long i = (long)arg;
	size_t slice = (size / nthr) & ~(2UL * 1024 * 1024 - 1);
	unsigned long s = (unsigned long)base + i * slice;
	size_t l = i == nthr - 1 ? size - i * slice : slice;

	pthread_barrier_wait(&bar_start);
	if (use_bpf ? bpf_wp(s, l, true) : uffd_wp(s, l, true))
		perror("wp");
	pthread_barrier_wait(&bar_end);
	return NULL;
}

static double parallel_wp(void)
{
	pthread_t t[256];
	double t0;

	pthread_barrier_init(&bar_start, NULL, nthr + 1);
	pthread_barrier_init(&bar_end, NULL, nthr + 1);
	for (long i = 0; i < nthr; i++)
		pthread_create(&t[i], NULL, worker, (void *)i);
	pthread_barrier_wait(&bar_start);
	t0 = now();
	pthread_barrier_wait(&bar_end);
	t0 = now() - t0;
	for (int i = 0; i < nthr; i++)
		pthread_join(t[i], NULL);
	pthread_barrier_destroy(&bar_start);
	pthread_barrier_destroy(&bar_end);
	return t0;
}

static void populate(void)
{
	for (size_t o = 0; o < size; o += PS)
		base[o] = 1;
}

int main(int argc, char **argv)
{
	struct rmtest_bpf *skel;
	double t;

	if (argc < 3) {
		fprintf(stderr, "usage: %s SIZE_GIB THREADS...\n", argv[0]);
		return 1;
	}
	size = (size_t)(atof(argv[1]) * (1UL << 30)) & ~(PS - 1);
	base = mmap(NULL, size, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	madvise(base, size, MADV_NOHUGEPAGE);
	populate();

	/* fork */
	t = now();
	pid_t p = fork();
	if (p == 0)
		_exit(0);
	t = now() - t;
	waitpid(p, NULL, 0);
	printf("%s GiB fork %.2f ms\n", argv[1], t * 1e3);
	populate();	/* break COW so the next tests see private pages */

	t = now();
	mprotect(base, size, PROT_READ);
	t = now() - t;
	mprotect(base, size, PROT_READ | PROT_WRITE);
	printf("%s GiB mprotect %.2f ms\n", argv[1], t * 1e3);

	skel = rmtest_bpf__open_and_load();
	for (int a = 2; a < argc; a++) {
		nthr = atoi(argv[a]);

		/* uffd */
		struct uffdio_api api = { .api = UFFD_API,
			.features = UFFD_FEATURE_PAGEFAULT_FLAG_WP |
				    UFFD_FEATURE_WP_UNPOPULATED };
		uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
		ioctl(uffd, UFFDIO_API, &api);
		struct uffdio_register reg = { .range = { (unsigned long)base, size },
					       .mode = UFFDIO_REGISTER_MODE_WP };
		if (ioctl(uffd, UFFDIO_REGISTER, &reg))
			perror("register");
		use_bpf = false;
		t = parallel_wp();
		printf("%s GiB uffd threads %d %.2f ms\n", argv[1], nthr, t * 1e3);
		close(uffd);

		for (int unpop = 0; unpop < 2; unpop++) {
			struct bpf_link *l = bpf_map__attach_fault_ops(
				skel->maps.ops_wp_only, base, size,
				BPF_FAULT_FLAG_WP |
				(unpop ? BPF_FAULT_FLAG_WP_UNPOPULATED : 0));

			if (!l) {
				perror("attach");
				return 1;
			}
			link_fd = bpf_link__fd(l);
			use_bpf = true;
			t = parallel_wp();
			printf("%s GiB bpf%s threads %d %.2f ms\n", argv[1],
			       unpop ? "-unpop" : "", nthr, t * 1e3);
			bpf_link__destroy(l);
		}
	}
	return 0;
}
