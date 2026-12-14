# Forkless Redis snapshots with bpf_fault: results

Redis 7.2.7 snapshotting its heap without `fork()`, using the livesnap
module (`src/modules/livesnap`, which leaves Redis itself unmodified). The
module write-protects the heap and saves each page's old contents on first
write. Three mechanisms are compared with
Redis's own `BGSAVE` and with a raw fork dump:

- **bpf_fault**: a BPF `struct_ops` program handles write-protect faults in
  the kernel, in the faulting thread.
- **userfaultfd (uffd)**: write-protect mode; a handler thread copies the
  page and un-protects it while the writer waits.
- **fork**: the module forks and the child writes the same raw page image.

Machine: CloudLab c6525-25g (AMD EPYC 7302P 16-core, 125 GB RAM, SATA SSD),
the bpf-fault kernel (6.17) with the commits below. Redis pinned to CPUs
0-7, memtier_benchmark load from CPUs 8-15. Scripts and how to rerun
everything: [README.md](README.md).

How a snapshot runs, and the module's commands, are described in
[src/modules/livesnap/README.md](../../src/modules/livesnap/README.md).

## Kernel changes (bpf-fault kernel, branch `bpf-fault-remove`)

- `64b770930b5e` – `handle_remove(ctx, page)` callback in `fault_ops`,
  called from `madvise(DONTNEED/FREE/REMOVE)` and `munmap` for each page that
  is still write-protected, before it is freed. Synchronous, so the page can
  be saved; userfaultfd's `EVENT_REMOVE` only announces the discard after the
  fact. Also an opt-in link flag `BPF_FAULT_FLAG_WP_UNPOPULATED` (protect
  unpopulated pages with markers, like `UFFD_FEATURE_WP_UNPOPULATED`).
- `8d0cb06cb868` – retry the WP fault if the PTE changed while the fault lock
  was dropped, instead of calling the program with a NULL page (which would
  be recorded as the zero page).
- `f19eead88009` – per-link `wp_seq`: every WP enable bumps it; the fault
  clears the uffd-wp bit only if it is unchanged since before the program
  ran, otherwise it retries. Without this, a record-mode fault can undo a
  re-protect issued after its program ran, leaving a page writable with no
  further fault. Needed for pre-protect.

`rmtest` passes 72/72 checks on the final kernel (writes, DONTNEED,
MADV_FREE, munmap, MAP_FIXED, unpopulated and zero pages, link destroy;
two programs × two flag sets).

## Results

All performance numbers are means of 3 runs (6 for the non-PRE pause, uniform
and Gaussian key access), uniform load at 38.4k ops/s (half of capacity,
50% SET) unless noted. "writes" = unthrottled SET-only, ~77k ops/s.

### 1. Pause with pre-protect (default: one thread)

| Dataset | bpf PRE | uffd PRE | fork | RDB BGSAVE |
|---|---|---|---|---|
| 4 GiB | 0.94 ms | 0.91 ms | 57 ms | 58 ms |
| 16 GiB | 1.57 ms | 1.61 ms | 221 ms | 223 ms |
| 32 GiB | **2.55 ms** | 2.50 ms | 434 ms | 434 ms |
| 16 GiB writes | 1.76 ms | 1.72 ms | 263 ms | 260 ms |

Worst single request latency during the snapshot:

| Dataset | bpf PRE | uffd PRE |
|---|---|---|
| 4 GiB | 1.7 ms | 4.5 ms |
| 16 GiB | 2.1 ms | 2.8 ms |
| 32 GiB | 2.6 ms | 3.7 ms |
| 16 GiB writes | **3.2 ms** | 8.5 ms |

The pause no longer grows with the heap. At 32 GiB (bpf) it is: switch to
capture mode 2 µs, maps parse 1.7 ms (now the largest part), re-protect
~30 dirty pages 0.8 ms. Separately, START blocks the main thread for 3.3 ms.
Pre-protect itself takes ~760 ms in the background (two re-protect rounds).
Total snapshot time is unchanged and disk-bound (67 s at 32 GiB).

With the pause gone, the latency tail comes from faults: every page Redis
writes during pre-protect faults once, and a uffd fault waits for a round
trip to the handler thread. The gap is largest under the write load.

### 2. One pre-protect thread vs eight

| bpf PRE | Pause 8 thr | Pause 1 thr | Worst lat. 8 thr | Worst lat. 1 thr | Pre-protect phase 8 → 1 thr |
|---|---|---|---|---|---|
| 4 GiB | 1.10 ms | 0.94 ms | 2.3 ms | 1.7 ms | 14 → 100 ms |
| 16 GiB | 1.79 ms | 1.57 ms | 4.5 ms | 2.1 ms | 56 → 382 ms |
| 32 GiB | 2.75 ms | 2.55 ms | 4.3 ms | 2.6 ms | 105 → 762 ms |
| 16 GiB writes | 1.96 ms | 1.76 ms | 3.8 ms | 3.2 ms | 56 → 391 ms |

The protecting threads inherit Redis's CPU pinning, so eight of them compete
with the main thread; one barely disturbs it. The slower phase also leaves
time for an extra re-protect round, so the freeze has fewer pages left. The
only cost is that the snapshot point comes later after START. uffd behaves
the same (32 GiB: pause 2.71 → 2.50 ms, worst latency 9.1 → 3.7 ms). PRE
therefore defaults to one thread; `THREADS n` overrides it.

### 3. Pause without pre-protect (whole heap protected inside the freeze)

| Dataset | bpf (8 thr) | uffd (8 thr) | fork | RDB | bpf (1 thr) |
|---|---|---|---|---|---|
| 4 GiB | 14.4 ms | 15.9 ms | 58.0 ms | 57.5 ms | 98 ms |
| 16 GiB | 50.5 ms | 52.3 ms | 223 ms | 223 ms | 381 ms |
| 32 GiB | 100.6 ms | 100.9 ms | 437 ms | 434 ms | 763 ms |

Nearly all of the freeze is `change_protection` walking page tables, shared
by bpf_fault, uffd and mprotect. `wpbench`, write-protecting 16 GiB:

| Threads | mprotect | uffd | bpf |
|---|---|---|---|
| 1 | 377 ms | 381 ms | 381 ms |
| 4 | – | 102 ms | 100 ms |
| 8 | – | 53 ms | 53 ms |
| 16 | – | 33 ms | 33 ms |

On one thread the protect costs ~1.7× a fork (24 vs 14 ms/GiB); fork can't be
parallelized, the protect can.

### 4. Cost of a protected first write (`faultbench`, 1 GiB region)

| | bpf | uffd | fork COW |
|---|---|---|---|
| One writer, per first write | 2.2 µs | 16.7 µs | 2.7 µs |
| Eight writers, faults/s | 0.90 M | 0.15 M | 0.72 M |

uffd stops scaling at its single handler thread.

### 5. Overhead (non-PRE runs)

| Dataset | Mode | Pause | Total | Extra memory (peak) | Extra CPU | Pages saved on write |
|---|---|---|---|---|---|---|
| 32 GiB | bpf | 101 ms | 67.5 s | 0 | 14.6 s | 29,440 |
| 32 GiB | uffd | 101 ms | 67.5 s | 0 | 14.6 s | 29,573 |
| 32 GiB | fork | 434 ms | 68.8 s | 476 MB | 12.6 s | – |
| 32 GiB | RDB | 432 ms | 101.7 s | 685 MB | 102.1 s | – |
| 16 GiB writes | bpf | 57 ms | 36.2 s | 0 | 7.7 s | 24,932 |
| 16 GiB writes | uffd | 57 ms | 36.2 s | 0 | 7.6 s | 23,132 |
| 16 GiB writes | fork | 263 ms | 36.7 s | 820 MB | 7.0 s | – |
| 16 GiB writes | RDB | 260 ms | 50.6 s | 1,056 MB | 50.3 s | – |

bpf and uffd stage saved pages in buffers reserved at module load (2 GiB);
the largest backlog seen was ~1 MB.

### 6. Correctness

The module copies the whole heap at the freeze point (oracle); `snapcmp`
compares the image page by page. Dataset 150k keys × 20 KB (~2.9 GB, 735k
pages). "churn" = SET + DEL + `MEMORY PURGE` every 20 ms. Control cases
remove one safeguard and pass only if pages differ.

| Case | Mode | Pages differ | Saved on write | Saved before discard | Expect |
|---|---|---|---|---|---|
| bpf-set | bpf | 0 | 323,526 | 23 | same |
| bpf-churn | bpf | 0 | 202,602 | 59,123 | same |
| bpf-holes | bpf | 0 | 199,130 | 0 | same |
| bpf-holes-churn | bpf | 0 | 122,212 | 786 | same |
| uffd-set | uffd | 0 | 50,456 | 0 | same |
| uffd-holes | uffd | 0 | 36,292 | 0 | same |
| bpf-pre-set | bpf PRE | 0 | 312,252 | 6 | same |
| bpf-pre-churn | bpf PRE | 0 | 213,331 | 64,379 | same |
| bpf-pre-holes-churn | bpf PRE | 0 | 116,858 | 173 | same |
| uffd-pre-set | uffd PRE | 0 | 53,080 | 0 | same |
| ctl: bpf, no remove callback | bpf | 51,633 | 159,406 | 0 | diff |
| ctl: bpf, unpopulated unprotected | bpf | 44,478 | 108,132 | 0 | diff |
| ctl: uffd under churn | uffd | 14,364 | 42,319 | 0 (29,548 events) | diff |
| ctl: uffd, unpopulated unprotected | uffd | 15,951 | 33,399 | 0 | diff |
| ctl: bpf PRE, unpopulated unprotected | bpf PRE | 59,261 | 88,032 | 0 | diff |

All pass. Repeats: bpf-set 11/11 and bpf-churn 11/11 identical; uffd-set
differed in 4 of 22 runs (3× 6 pages lost to jemalloc zeroing `calloc`
memory with `MADV_DONTNEED`; 1× a 1-page diff, unexplained). uffd under
churn loses pages because `EVENT_REMOVE` arrives after the page is gone;
bpf_fault's `handle_remove` saves them.

### 7. The pre-protect race (`racetest`)

Writers fault on a small protected region; the main loop re-protects every
page with a new fault and checks pagemap for pages that are writable although
their latest fault ran before the re-protect. With `preempt=full`:

| Kernel | Faults | Pages left writable |
|---|---|---|
| without `f19eead88009` | 36 M | 58 |
| with it | 41 M | 0 |

With the default voluntary preemption the race did not show up in short runs.

## Findings and caveats

- **Pre-protect makes the pause ~2.5 ms at 32 GiB**, for both bpf_fault and
  uffd. uffd can pre-protect without kernel changes: its handler records and
  un-protects in user space, so a lock shared by the handler and the freeze
  closes the race. bpf_fault needed `f19eead88009` because the kernel
  un-protects after the program returns.
- **What bpf_fault adds over uffd**: 7.5× cheaper faults (shorter latency
  tail, most visible under heavy writes) and saving pages before jemalloc
  discards them (uffd cannot, even with decay off: `calloc` zeroing uses
  `MADV_DONTNEED` regardless).
- **uffd write-protect must retry on `EAGAIN`.** While a REMOVE event is
  unread, `UFFDIO_WRITEPROTECT` returns `EAGAIN` (before changing anything).
  The module retries. The handler's own un-protect can fail the same way,
  and a failed un-protect wakes no one (Redis would hang), so the handler
  then uses `UFFDIO_WAKE` and lets the write fault again. Not seen in a run,
  but possible in every uffd mode.
- **Two short main-thread stalls**: START (2-3 ms) and the freeze (1-3 ms).
  START's work could move to the background thread; the maps parse could be
  replaced by tracking mapping changes (UNMAP notifications already cover
  most of it).
- **Releasing the bpf link costs ~28 ms/GiB** (re-walks every range under
  `mmap_write_lock`); done off the main thread. Skipping the walk when
  nothing is protected would be a cheap kernel improvement.
- **glibc rseq**: the kernel rewrites the main thread's `cpu_id` on
  migration; correctness tests run Redis with
  `GLIBC_TUNABLES=glibc.pthread.rseq=0`.
- **The module `MADV_DONTFORK`s libbpf's mappings**; otherwise `fork()` in
  the fork/RDB modes copied the ring buffers and took 40 ms longer.
- One machine, one Redis version, 3 runs per point.

## Reproducing

```sh
./setup_experiment.sh
./run_kernel_tests.sh                 # rmtest, racetest (sets preempt=full)
./run_microbench.sh                   # wpbench, faultbench
./run_correctness.sh
SIZES="4 16 32" WORKLOADS="uniform gauss" MODES="rdb fork uffd bpf bpf1" \
    ./run_snapshot_bench.sh
SIZES="4 16 32" WORKLOADS=uniform MODES="uffdpre bpfpre uffdpre8 bpfpre8" \
    ./run_snapshot_bench.sh
SIZES=16 WORKLOADS=writes \
    MODES="rdb fork uffd bpf uffdpre bpfpre uffdpre8 bpfpre8" ./run_snapshot_bench.sh
./analyze.py results/perf
```
