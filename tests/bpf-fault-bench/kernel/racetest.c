// SPDX-License-Identifier: GPL-2.0-only
/*
 * racetest NPAGES WRITERS SECONDS
 *
 * The pre-protect race: a write fault runs the bpf_fault program (which
 * records the page as dirty), then the kernel clears the page's uffd-wp
 * bit.  If user space re-protects the page in between (because it already
 * saw the record), the kernel's clear undoes the re-protect: the page ends
 * up writable although its last recorded fault predates the re-protect.
 *
 * Writers keep writing random pages of a small protected region; the BPF
 * program stores, per page, the time of the latest fault (mmapped array).
 * The main loop re-protects pages with a new fault time, then reads
 * /proc/self/pagemap.  A page that is not write-protected and whose latest
 * fault ran before the re-protect is a violation.  With the kernel's wp_seq check
 * such a fault retries instead (and records again, after the re-protect).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "racetest.skel.h"

#define PS 4096UL
#define PM_UFFD_WP (1ULL << 57)

static char *base;
static long npages;
static volatile int stop;
static volatile __u64 *ts;	/* mmapped BPF array: latest fault time */
static __u64 *seen;
static int link_fd, pm_fd;

static __u64 now_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int wp(unsigned long s, unsigned long l)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.link_fault_cmd.link_fd = link_fd;
	a.link_fault_cmd.flags = BPF_FAULT_WP_ENABLE;
	a.link_fault_cmd.start = s;
	a.link_fault_cmd.len = l;
	return syscall(__NR_bpf, BPF_LINK_FAULT_OPS_CMD, &a, sizeof(a));
}

static void *writer(void *arg)
{
	unsigned int seed = (unsigned long)arg * 7919 + 1;

	while (!stop) {
		long i = rand_r(&seed) % npages;

		((volatile char *)base)[i * PS] += 1;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	struct racetest_bpf *skel;
	struct bpf_link *l;
	pthread_t t[256];
	long nw, secs, iters = 0, reprot = 0, viol = 0, unprot_new = 0;
	long *dl;
	__u64 *rp_at, *pm;
	__u64 tend;

	if (argc < 4) {
		fprintf(stderr, "usage: %s NPAGES WRITERS SECONDS\n", argv[0]);
		return 1;
	}
	npages = atol(argv[1]);
	nw = atol(argv[2]);
	secs = atol(argv[3]);
	base = mmap(NULL, npages * PS, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
	madvise(base, npages * PS, MADV_NOHUGEPAGE);
	memset(base, 1, npages * PS);
	seen = calloc(npages, sizeof(*seen));
	dl = calloc(npages, sizeof(*dl));
	rp_at = calloc(npages, sizeof(*rp_at));
	pm = calloc(npages, sizeof(*pm));
	pm_fd = open("/proc/self/pagemap", O_RDONLY);

	skel = racetest_bpf__open();
	if (skel) {
		bpf_map__set_max_entries(skel->maps.ts, npages);
		skel->bss->region_base = (unsigned long)base;
	}
	if (!skel || racetest_bpf__load(skel)) {
		fprintf(stderr, "load failed\n");
		return 1;
	}
	l = bpf_map__attach_fault_ops(skel->maps.race_ops, base, npages * PS,
				      BPF_FAULT_FLAG_WP);
	if (!l) {
		perror("attach");
		return 1;
	}
	link_fd = bpf_link__fd(l);
	ts = mmap(NULL, (npages * 8 + PS - 1) & ~(PS - 1), PROT_READ,
		  MAP_SHARED, bpf_map__fd(skel->maps.ts), 0);
	if (ts == MAP_FAILED) {
		perror("mmap ts");
		return 1;
	}
	if (wp((unsigned long)base, npages * PS)) {
		perror("wp");
		return 1;
	}
	for (long i = 0; i < nw; i++)
		pthread_create(&t[i], NULL, writer, (void *)i);

	/*
	 * Every iteration: re-protect pages with a new fault, then check ALL
	 * pages.  A page that is writable although its latest fault ran
	 * before our latest re-protect of it was un-protected by a fault
	 * whose program ran before the re-protect: the race.  (A fault
	 * preempted inside the window clears the bit later, so the check
	 * must cover pages re-protected in earlier iterations too.)
	 */
	tend = now_ns() + secs * 1000000000ULL;
	while (now_ns() < tend) {
		long nd = 0;
		__u64 t_rp;

		for (long i = 0; i < npages; i++) {
			__u64 v = ts[i];

			if (v > seen[i]) {
				seen[i] = v;
				dl[nd++] = i;
			}
		}
		t_rp = now_ns();
		for (long k = 0; k < nd; k++) {
			wp((unsigned long)base + dl[k] * PS, PS);
			rp_at[dl[k]] = t_rp;
		}
		reprot += nd;
		if (pread(pm_fd, pm, npages * 8, ((unsigned long)base / PS) * 8) !=
		    npages * 8)
			continue;
		/* fault times are stored before the bit is cleared; the pagemap
		 * read took the PTE lock after the clear, so they are visible */
		for (long i = 0; i < npages; i++) {
			if (pm[i] & PM_UFFD_WP || !rp_at[i])
				continue;
			if (ts[i] > rp_at[i]) {
				unprot_new++;
				continue;
			}
			viol++;
			/* count once: protect again */
			rp_at[i] = now_ns();
			wp((unsigned long)base + i * PS, PS);
		}
		iters++;
	}
	stop = 1;
	for (long i = 0; i < nw; i++)
		pthread_join(t[i], NULL);
	printf("iters %ld faults %llu reprotected %ld "
	       "unprotected-with-newer-fault %ld VIOLATIONS %ld\n", iters,
	       (unsigned long long)skel->bss->faults, reprot, unprot_new, viol);
	return viol ? 2 : 0;
}
