# Forkless Redis snapshots with bpf_fault: results

Redis 8.12.2 snapshotting its heap without `fork()`, using the livesnap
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

The bpf-fault repo's `eval/db-snapshot` runs the kernel tests,
correctness cases, microbenchmarks and the main modes at 4/16/32 GiB; the
eight-thread, single-thread-freeze and write-load runs and the correctness
repeats are the extra commands under [Reproducing](#reproducing).

How a snapshot runs, and the module's commands, are described in
[src/modules/livesnap/README.md](../../src/modules/livesnap/README.md).

## Kernel changes (bpf-fault kernel, branch `bpf-fault-remove`)

- `110565c2d9ce` – `handle_remove(ctx, page)` callback in `fault_ops`,
  called from `madvise(DONTNEED/FREE/REMOVE)` and `munmap` for each page that
  is still write-protected, before it is freed. Synchronous, so the page can
  be saved; userfaultfd's `EVENT_REMOVE` only announces the discard after the
  fact. Also an opt-in link flag `BPF_FAULT_FLAG_WP_UNPOPULATED` (protect
  unpopulated pages with markers, like `UFFD_FEATURE_WP_UNPOPULATED`).
- `e999c1ea2889` – retry the WP fault if the PTE changed while the fault lock
  was dropped, instead of calling the program with a NULL page (which would
  be recorded as the zero page).
- `ceef4a0eb9dc` – per-link `wp_seq`: every WP enable bumps it; the fault
  clears the uffd-wp bit only if it is unchanged since before the program
  ran, otherwise it retries. Without this, a record-mode fault can undo a
  re-protect issued after its program ran, leaving a page writable with no
  further fault. Needed for pre-protect.

`rmtest` passes 72/72 checks on the final kernel (writes, DONTNEED,
MADV_FREE, munmap, MAP_FIXED, unpopulated and zero pages, link destroy;
two programs × two flag sets).

## Results

All performance numbers are means of 3 runs, uniform load at 38.4k ops/s
(half of capacity, 50% SET) unless noted. "writes" = unthrottled
SET-only, ~77k ops/s.

### 1. Pause with pre-protect (default: one thread)

| Dataset | bpf PRE | uffd PRE | fork | RDB BGSAVE |
|---|---|---|---|---|
| 4 GiB | 1.08 ms | 1.04 ms | 55 ms | 55 ms |
| 16 GiB | 1.78 ms | 1.72 ms | 213 ms | 215 ms |
| 32 GiB | **2.60 ms** | 2.68 ms | 429 ms | 431 ms |
| 16 GiB writes | 1.89 ms | 1.77 ms | 222 ms | 223 ms |

Worst single request latency during the snapshot:

| Dataset | bpf PRE | uffd PRE |
|---|---|---|
| 4 GiB | 2.5 ms | 5.6 ms |
| 16 GiB | 2.9 ms | 5.6 ms |
| 32 GiB | 2.2 ms | 5.2 ms |
| 16 GiB writes | **3.3 ms** | 6.4 ms |

The pause no longer grows with the heap. At 32 GiB (bpf) it is: switch to
capture mode 3 µs, maps parse 1.8 ms (now the largest part), re-protect
~20 dirty pages 0.7 ms. Separately, START blocks the main thread for 3.1 ms.
Pre-protect itself takes ~760 ms in the background (two re-protect rounds).
Total snapshot time is unchanged and disk-bound (66 s at 32 GiB).

With the pause gone, the latency tail comes from faults: every page Redis
writes during pre-protect faults once, and a uffd fault waits for a round
trip to the handler thread: uffd's worst case is about twice bpf_fault's.

### 2. One pre-protect thread vs eight

| bpf PRE | Pause 8 thr | Pause 1 thr | Worst lat. 8 thr | Worst lat. 1 thr | Pre-protect phase 8 → 1 thr |
|---|---|---|---|---|---|
| 4 GiB | 1.34 ms | 1.08 ms | 3.1 ms | 2.5 ms | 16 → 95 ms |
| 16 GiB | 1.93 ms | 1.78 ms | 3.9 ms | 2.9 ms | 54 → 378 ms |
| 32 GiB | 2.76 ms | 2.60 ms | 4.9 ms | 2.2 ms | 104 → 759 ms |
| 16 GiB writes | 2.04 ms | 1.89 ms | 4.1 ms | 3.3 ms | 56 → 390 ms |

The protecting threads inherit Redis's CPU pinning, so eight of them compete
with the main thread; one barely disturbs it. The slower phase also leaves
time for a second re-protect round at 16 and 32 GiB. The only cost is that
the snapshot point comes later after START. uffd behaves the same (32 GiB:
pause 2.86 → 2.68 ms, worst latency 10.9 → 5.2 ms). PRE therefore
defaults to one thread; `THREADS n` overrides it.

### 3. Pause without pre-protect (whole heap protected inside the freeze)

| Dataset | bpf (8 thr) | uffd (8 thr) | fork | RDB | bpf (1 thr) |
|---|---|---|---|---|---|
| 4 GiB | 16.7 ms | 16.1 ms | 54.6 ms | 54.6 ms | 97 ms |
| 16 GiB | 49.8 ms | 54.3 ms | 213 ms | 215 ms | 376 ms |
| 32 GiB | 99.2 ms | 103.1 ms | 429 ms | 431 ms | 748 ms |

Nearly all of the freeze is `change_protection` walking page tables, shared
by bpf_fault, uffd and mprotect. `wpbench`, write-protecting 16 GiB:

| Threads | mprotect | uffd | bpf |
|---|---|---|---|
| 1 | 379 ms | 384 ms | 381 ms |
| 4 | – | 107 ms | 107 ms |
| 8 | – | 61 ms | 61 ms |
| 16 | – | 37 ms | 37 ms |

On one thread the protect costs ~1.7× a fork (24 vs 14 ms/GiB); fork can't be
parallelized, the protect can.

### 4. Cost of a protected first write (`faultbench`, 1 GiB region)

| | bpf | uffd | fork COW |
|---|---|---|---|
| One writer, per first write | 2.2 µs | 15.8 µs | 2.7 µs |
| Eight writers, faults/s | 0.89 M | 0.15 M | 0.71 M |

uffd stops scaling at its single handler thread.

### 5. Overhead (non-PRE runs)

| Dataset | Mode | Pause | Total | Extra memory (peak) | Extra CPU | Pages saved on write |
|---|---|---|---|---|---|---|
| 32 GiB | bpf | 99 ms | 66.5 s | 0 | 14.8 s | 22,361 |
| 32 GiB | uffd | 103 ms | 66.4 s | 0 | 14.4 s | 22,309 |
| 32 GiB | fork | 429 ms | 67.9 s | 342 MB | 12.5 s | – |
| 32 GiB | RDB | 431 ms | 80.8 s | 406 MB | 80.7 s | – |
| 16 GiB writes | bpf | 51 ms | 35.8 s | 0 | 7.4 s | 17,092 |
| 16 GiB writes | uffd | 53 ms | 35.7 s | 0 | 7.4 s | 16,080 |
| 16 GiB writes | fork | 222 ms | 36.1 s | 639 MB | 6.7 s | – |
| 16 GiB writes | RDB | 223 ms | 40.4 s | 708 MB | 40.1 s | – |

bpf and uffd stage saved pages in buffers reserved at module load (2 GiB);
the largest backlog seen was ~1 MB. RDB is faster than on Redis 7.2.7
(81 vs 102 s at 32 GiB); the other modes are unchanged.

### 6. Correctness

The module copies the whole heap at the freeze point (oracle); `snapcmp`
compares the image page by page. Dataset 150k keys × 20 KB (~2.9 GB, 735k
pages). "churn" = SET + DEL + `MEMORY PURGE` every 20 ms. Control cases
remove one safeguard and pass only if pages differ.

| Case | Mode | Pages differ | Saved on write | Saved before discard | Expect |
|---|---|---|---|---|---|
| bpf-set | bpf | 0 | 174,549 | 29 | same |
| bpf-churn | bpf | 0 | 97,105 | 90,536 | same |
| bpf-holes | bpf | 0 | 127,289 | 0 | same |
| bpf-holes-churn | bpf | 0 | 52,360 | 8,315 | same |
| uffd-set | uffd | 0 | 41,927 | 0 | same |
| uffd-holes | uffd | 0 | 29,296 | 0 | same |
| bpf-pre-set | bpf PRE | 0 | 196,253 | 60 | same |
| bpf-pre-churn | bpf PRE | 0 | 95,848 | 102,087 | same |
| bpf-pre-holes-churn | bpf PRE | 0 | 51,152 | 6,989 | same |
| uffd-pre-set | uffd PRE | 0 | 42,820 | 0 | same |
| ctl: bpf, no remove callback | bpf | 76,652 | 63,134 | 0 | diff |
| ctl: bpf, unpopulated unprotected | bpf | 45,614 | 56,955 | 0 | diff |
| ctl: uffd under churn | uffd | 25,001 | 23,993 | 0 (43,105 events) | diff |
| ctl: uffd, unpopulated unprotected | uffd | 17,753 | 24,769 | 0 | diff |
| ctl: bpf PRE, unpopulated unprotected | bpf PRE | 50,543 | 58,893 | 0 | diff |

All pass. Repeats: bpf-set 11/11, bpf-churn 11/11 and uffd-set 22/22
identical. (On Redis 7.2.7 uffd-set differed in 4 of 22 runs: 3× 6 pages
lost to jemalloc zeroing `calloc` memory with `MADV_DONTNEED`, 1× a 1-page
diff, unexplained.) uffd under
churn loses pages because `EVENT_REMOVE` arrives after the page is gone;
bpf_fault's `handle_remove` saves them.

### 7. The pre-protect race (`racetest`)

Writers fault on a small protected region; the main loop re-protects every
page with a new fault and checks pagemap for pages that are writable although
their latest fault ran before the re-protect. With `preempt=full`:

| Kernel | Faults | Pages left writable |
|---|---|---|
| without `ceef4a0eb9dc` | 36 M | 58 |
| with it | 41 M | 0 |

With the default voluntary preemption the race did not show up in short runs.

## Findings and caveats

- **Pre-protect makes the pause ~2.5 ms at 32 GiB**, for both bpf_fault and
  uffd. uffd can pre-protect without kernel changes: its handler records and
  un-protects in user space, so a lock shared by the handler and the freeze
  closes the race. bpf_fault needed `ceef4a0eb9dc` because the kernel
  un-protects after the program returns.
- **What bpf_fault adds over uffd**: 7× cheaper faults (about half the
  worst-case latency during a PRE snapshot) and saving pages before jemalloc
  discards them (uffd cannot, even with decay off: `calloc` zeroing uses
  `MADV_DONTNEED` regardless).
- **uffd write-protect must retry on `EAGAIN`.** While a REMOVE event is
  unread, `UFFDIO_WRITEPROTECT` returns `EAGAIN` (before changing anything).
  The module retries. The handler's own un-protect can fail the same way,
  and a failed un-protect wakes no one (Redis would hang), so the handler
  then uses `UFFDIO_WAKE` and lets the write fault again. Not seen in a run,
  but possible in every uffd mode.
- **Two short main-thread stalls**: START (1-3 ms) and the freeze (1-3 ms).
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
- One machine, 3 runs per point.

## Reproducing

```sh
./setup_experiment.sh
./run_kernel_tests.sh                 # rmtest, racetest (sets preempt=full)
./run_microbench.sh                   # wpbench, faultbench
./run_correctness.sh
for i in $(seq 22); do                # repeats (11 for bpf-set, bpf-churn)
    ONLY=uffd-set RESULTS_DIR=results/rep/uffd-set-$i ./run_correctness.sh
done
SIZES="4 16 32" WORKLOADS=uniform \
    MODES="rdb fork uffd bpf bpf1 uffdpre bpfpre uffdpre8 bpfpre8" \
    ./run_snapshot_bench.sh
SIZES=16 WORKLOADS=writes \
    MODES="rdb fork uffd bpf uffdpre bpfpre uffdpre8 bpfpre8" ./run_snapshot_bench.sh
./analyze.py results/perf
```
