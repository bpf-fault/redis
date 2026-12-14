# Redis Snapshot Benchmark

Benchmarks and tests for the livesnap module (`src/modules/livesnap`),
which snapshots a running Redis without `fork()` using `bpf_fault` or
userfaultfd write protection. Results from a CloudLab c6525-25g are in
[RESULTS.md](RESULTS.md).

| Script | What it does |
|---|---|
| `setup_experiment.sh` | install deps, build Redis, the module and the kernel tests, check kernel support, smoke test |
| `run_snapshot_bench.sh` | pause, latency, memory and CPU of one snapshot per run, under a memtier load (`analyze.py` summarizes) |
| `run_correctness.sh` | byte-exact comparison of live snapshots with a stop-the-world oracle, plus negative controls |
| `run_kernel_tests.sh` | `rmtest` (handle_remove, WP_UNPOPULATED) and `racetest` (WP fault vs. re-protect race) |
| `run_microbench.sh` | `wpbench` (cost of protecting a region) and `faultbench` (cost of a protected first write) |

## Snapshot modes (`run_snapshot_bench.sh`)

| mode | mechanism |
|---|---|
| `rdb` | stock `BGSAVE` (fork + RDB serialization) |
| `fork` | livesnap: fork, child writes a raw memory image |
| `uffd` | livesnap, userfaultfd WP; the whole heap protected inside the freeze on 8 threads |
| `bpf` | livesnap, bpf_fault WP (+ `handle_remove`); same freeze |
| `bpf1` | `bpf` with a single-threaded freeze |
| `uffdpre`, `bpfpre` | pre-protect while Redis runs; the freeze re-protects only pages written since (one thread) |
| `uffdpre8`, `bpfpre8` | the same with 8 pre-protect threads |

Workloads: `uniform` (50% SET at half of capacity, the default), `gauss`
(Gaussian key access), `writes` (unthrottled SET-only), `resize` (SET with
256-2048 B values, which makes jemalloc purge). Redis runs on CPUs 0-7 and
memtier on 8-15 (`REDIS_CPUS`, `MEMTIER_CPUS`).

Each run writes `s<size>-<workload>-<mode>-<iter>.{meta,json,mem,memtier}`;
`analyze.py <dir>` writes `runs.csv` and a mean/stddev `summary.md`. A
configuration whose `.meta` exists is skipped, so the benchmark resumes
where it stopped.

## Correctness cases (`run_correctness.sh`)

A 3 GB dataset (150k keys × 20 KB) under SET load, or under churn (SET +
DEL + `MEMORY PURGE` every 20 ms); `holes` cases delete half the keys and
purge first, leaving unpopulated pages inside mappings. Each snapshot also
writes an oracle image at the freeze point; `snapcmp` compares them.

- bpf cases, with and without `PRE`, must match exactly.
- uffd cases that should match can lose pages that jemalloc zeroes for
  `calloc` with `MADV_DONTNEED`; these are reported as `UFFD-LOSS` and do
  not fail the run.
- `ctl-*` controls disable one safeguard (`NOREMOVE`, `NOUNPOP`) or run uffd
  under churn and must differ.

## Usage

```sh
./setup_experiment.sh                 # once, on the bpf-fault kernel
./run_kernel_tests.sh
./run_microbench.sh
./run_correctness.sh                  # about 20 minutes
./run_snapshot_bench.sh               # about 1 hour with the defaults
./analyze.py results/perf
```

All scripts take `RESULTS_DIR`; the run scripts also take `SCRATCH_DIR` for
snapshot images (up to the dataset size). `run_snapshot_bench.sh` takes
`SIZES`, `MODES`, `WORKLOADS`, `ITERATIONS` and `RATE`.

Requires: the bpf-fault kernel from the `bpf-fault-remove` branch and its
libbpf/bpftool (`install_kernel.sh` in the bpf-fault artifact),
`memtier_benchmark` with `--stats-interval` (`install_memtier.sh`), sudo,
cgroup v2 with systemd, and RAM for the largest dataset (32 GiB of data
is about 43 GB resident) plus 2 GiB of module staging buffers.

`racetest` needs full kernel preemption to show the race;
`run_kernel_tests.sh` switches `/sys/kernel/debug/sched/preempt` to `full`
for its duration and restores the previous mode. On a kernel without the
`wp_seq` commit it finds pages left writable (58 in 36M faults in our runs);
with it, none.
