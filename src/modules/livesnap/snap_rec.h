/* Shared between snap.bpf.c, livesnap.c and snapcmp.c. */
#ifndef SNAP_REC_H
#define SNAP_REC_H

#define SNAP_PAGE_SIZE 4096

/* bpf_fault_ops_ctx.fault_type values (anonymous enum in mm_types.h) */
#define KFAULT_WP 1
#define KFAULT_REMOVE 2
#define KFAULT_UNMAP 3

/*
 * REC_DIRTY: pre-protect phase (record_only=1): the page was written or
 * discarded and must be write-protected again at the freeze.  No data.
 */
enum snap_kind { REC_DATA = 1, REC_ZERO = 2, REC_LOST = 3, REC_DIRTY = 4 };
enum snap_src { SRC_WP = 1, SRC_REMOVE = 2, SRC_UNMAP = 3 };
enum snap_ctr { CTR_WP, CTR_REMOVE, CTR_UNMAP, CTR_DROP, CTR_DIRTY, CTR_MAX };

struct snap_rec {
	__u64 addr;
	__u32 kind;
	__u32 src;
};

struct snap_rec_data {
	struct snap_rec hdr;
	__u8 data[SNAP_PAGE_SIZE];
};

/* Image file layout: header, region table, page-aligned region data. */
#define SNAP_MAGIC "LSNAPv1\0"
#define SNAP_MAX_REGIONS 8192

enum snap_region_kind {
	RK_WP = 1,	/* anonymous, write-protected and streamed */
	RK_COPY = 2,	/* file-backed private (.data), copied at freeze */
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
