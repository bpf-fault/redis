/* Snapshot image format, shared by livesnap.c and its tools. */
#ifndef SNAP_REC_H
#define SNAP_REC_H

/* Image file layout: header, region table, page-aligned region data. */
#define SNAP_MAGIC "LSNAPv1\0"
#define SNAP_MAX_REGIONS 8192

enum snap_region_kind {
	RK_WP = 1,	/* anonymous memory */
	RK_COPY = 2,	/* file-backed private (.data) */
};

struct snap_img_region {
	__u64 start;
	__u64 len;
	__u64 file_off;
	__u32 kind;
	__u32 flags;
	char name[48];
};

struct snap_img_hdr {
	char magic[8];
	__u32 nregions;
	__u32 complete;		/* 1 once the image is fully written */
	__u64 data_off;
	__u64 total_len;
	__u64 freeze_ns;	/* CLOCK_MONOTONIC at freeze */
};

#endif
