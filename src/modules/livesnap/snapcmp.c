// SPDX-License-Identifier: GPL-2.0-only
/*
 * snapcmp IMAGE ORACLE [-v]
 *
 * Compare a live snapshot image against the stop-the-world oracle taken at
 * the same freeze point.  Both must have the same region table.  Reports
 * per-region page mismatches and a final
 *   RESULT pages=N diff=M regions_with_diff=R complete=0|1
 * line.  Exit status 0 iff the images are identical and complete.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "snap_rec.h"

#define PS 4096UL
#define BUFSZ (8UL << 20)

static int read_hdr(int fd, struct snap_img_hdr *h,
		    struct snap_img_region **regs)
{
	size_t sz;

	if (pread(fd, h, sizeof(*h), 0) != sizeof(*h) ||
	    memcmp(h->magic, SNAP_MAGIC, 8))
		return -1;
	sz = h->nregions * sizeof(struct snap_img_region);
	*regs = malloc(sz);
	if (pread(fd, *regs, sz, sizeof(*h)) != (ssize_t)sz)
		return -1;
	return 0;
}

static void readn(int fd, char *buf, size_t len, off_t off)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = pread(fd, buf + done, len - done, off + done);

		if (n <= 0) {	/* past EOF (sparse tail): zeros */
			memset(buf + done, 0, len - done);
			return;
		}
		done += n;
	}
}

int main(int argc, char **argv)
{
	struct snap_img_hdr ha, hb;
	struct snap_img_region *ra, *rb;
	unsigned long long pages = 0, diff = 0;
	int fa, fb, verbose = argc > 3 && !strcmp(argv[3], "-v");
	unsigned nreg_diff = 0, shown = 0;
	char *ba = malloc(BUFSZ), *bb = malloc(BUFSZ);

	if (argc < 3) {
		fprintf(stderr, "usage: %s IMAGE ORACLE [-v]\n", argv[0]);
		return 2;
	}
	fa = open(argv[1], O_RDONLY);
	fb = open(argv[2], O_RDONLY);
	if (fa < 0 || fb < 0 || read_hdr(fa, &ha, &ra) ||
	    read_hdr(fb, &hb, &rb)) {
		fprintf(stderr, "cannot read images\n");
		return 2;
	}
	if (ha.nregions != hb.nregions) {
		printf("region count differs: %u vs %u\n", ha.nregions,
		       hb.nregions);
		return 1;
	}
	for (unsigned r = 0; r < ha.nregions; r++) {
		unsigned long long rdiff = 0, first = 0;

		if (ra[r].start != rb[r].start || ra[r].len != rb[r].len) {
			printf("region %u layout differs\n", r);
			return 1;
		}
		for (unsigned long o = 0; o < ra[r].len; o += BUFSZ) {
			size_t l = ra[r].len - o < BUFSZ ? ra[r].len - o : BUFSZ;

			readn(fa, ba, l, ra[r].file_off + o);
			readn(fb, bb, l, rb[r].file_off + o);
			for (size_t p = 0; p < l; p += PS) {
				pages++;
				if (memcmp(ba + p, bb + p, PS)) {
					if (!rdiff)
						first = ra[r].start + o + p;
					rdiff++;
					if (verbose && shown < 20) {
						int nb = 0;

						for (size_t i = 0; i < PS; i++)
							nb += ba[p + i] != bb[p + i];
						printf("  diff page 0x%llx (%s) %d bytes\n",
						       (unsigned long long)(ra[r].start + o + p),
						       ra[r].name, nb);
						shown++;
					}
				}
			}
		}
		if (rdiff) {
			nreg_diff++;
			diff += rdiff;
			printf("region %3u %-20.20s %s 0x%llx+%llu MiB: %llu pages differ (first 0x%llx)\n",
			       r, ra[r].name, ra[r].kind == RK_WP ? "wp  " : "copy",
			       (unsigned long long)ra[r].start,
			       (unsigned long long)(ra[r].len >> 20), rdiff, first);
		}
	}
	printf("RESULT pages=%llu diff=%llu regions_with_diff=%u complete=%u\n",
	       pages, diff, nreg_diff, ha.complete);
	return diff || !ha.complete;
}
