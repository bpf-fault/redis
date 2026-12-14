# livesnap: forkless Redis snapshots with bpf_fault

A Redis module that snapshots the server's memory without `fork()`. It
write-protects the heap, streams it to an image file from a background
thread while Redis keeps serving, and saves each page's old contents the
first time Redis writes it. Three ways of preserving those pages are built
in, so they can be compared on the same image format:

| Mode | Mechanism |
|---|---|
| `bpf` | `bpf_fault` write protection: a BPF program copies the old page into a ring buffer in the faulting thread, which never blocks. Its `handle_remove` callback also saves pages jemalloc discards (`MADV_DONTNEED`/`MADV_FREE`, `munmap`) before they are freed. |
| `uffd` | userfaultfd write protection: a handler thread copies the page and un-protects it while the writer waits. Pages discarded mid-snapshot are lost (`EVENT_REMOVE` arrives after the fact). |
| `fork` | `RedisModule_Fork`: the child writes the same raw image (copy-on-write). |
| `sync` | stop the world and write everything (reference). |

The image is a raw copy of the process's private writable memory (anonymous
`rw-p` mappings and the executable's `.data`), not an RDB file: the module
exists to compare snapshot mechanisms, not to replace RDB.

## Source layout

- `livesnap.c`, `livesnap.h`: the commands, image format, scanner
  thread and freeze, independent of how pages are protected.
- `backend_uffd.c`: the userfaultfd backend. A backend fills in
  `struct snap_backend` (`livesnap.h`): prepare, register, protect,
  drain captured pages, tear down, and the pre-protect hooks.
- `backend_bpf.c`, `snap.bpf.c`: the bpf_fault backend and its BPF
  program.
- `snapcmp.c`: compares two images page by page.

## Requirements

- The bpf-fault kernel built from the `bpf-fault-remove` branch
  (`handle_remove`, `BPF_FAULT_FLAG_WP_UNPOPULATED`, the WP-fault retry and
  `wp_seq` fixes), and its libbpf and bpftool in `/usr/local`
  (`install_kernel.sh` in the bpf-fault artifact).
- clang, libelf, zlib. Root, or `CAP_BPF` + `CAP_PERFMON` + unprivileged
  userfaultfd.

## Build

```sh
make            # livesnap.so and snapcmp; LINUX= points at the kernel tree
```

The BPF program is compiled against the running kernel's BTF, so build on
the bpf-fault kernel.

## Use

```
redis-server --loadmodule ./livesnap.so [BUF <MiB>] [THREADS <n>]

LIVESNAP START <bpf|uffd|fork|sync> <image-path>
               [PRE [ROUNDS n]] [THREADS n]
               [VERIFY <oracle-path>] [NOREMOVE] [NOUNPOP] [NOPURGE]
LIVESNAP STATUS
```

- `BUF`: staging memory for saved pages, reserved at load (default 1024 MiB).
- `THREADS` (load argument): threads that write-protect the heap inside the
  freeze when `PRE` is not given (default 1).
- `PRE`: write-protect the heap *before* the freeze, while Redis keeps
  serving. During this phase the fault handler only records which pages are
  written, and up to `ROUNDS` (default 3) rounds re-protect them. The
  command returns at once; the freeze runs later in a module timer: it
  switches the handler to capture mode, re-protects the pages written since
  the last round, and protects mappings created since START. The pause is
  then about 2.5 ms for a 32 GiB heap instead of about 100 ms.
  Pre-protection uses one thread unless `THREADS n` is given: more threads
  compete with Redis for its CPUs.
- `VERIFY`: also write a stop-the-world image at the same freeze point;
  `snapcmp IMAGE ORACLE [-v]` compares the two page by page.
- `NOREMOVE`, `NOUNPOP`: disable `handle_remove` / protection of unpopulated
  pages (negative controls for the tests). `NOPURGE`: also turn jemalloc's
  decay off for a bpf snapshot; a uffd snapshot always turns it off for its
  duration, since uffd cannot save purged pages.
- `STATUS` returns the phase (`idle`, `pre`, `running`, `scan_done`,
  `done`, `failed`) and timing and counter fields.

## How a snapshot runs

1. **Start** (in the command): attach the BPF link (or create the
   userfaultfd), parse `/proc/self/maps`, register the heap ranges.
2. **Pre-protect** (`PRE`, background thread): protect everything; the
   handler records written pages; re-protect them in rounds.
3. **Freeze** (main thread, between commands): switch to capture mode and
   re-protect recent dirty pages (`PRE`), or protect the whole heap on
   `THREADS` threads.
4. **Scan** (background thread, 2 MiB chunks): drain saved pages to the
   image, write resident pages not yet saved, un-protect the chunk. A page
   saved before the scanner reaches it is skipped; one saved later
   overwrites the scanner's copy.
5. **Finish**: `fdatasync`, write the header, release the link on the
   scanner thread.

Switching from record to capture mode must not let a record-mode fault
un-protect a page the freeze just re-protected. With uffd the handler
records and resolves under a lock the freeze also takes. With bpf_fault the
kernel un-protects after the program returns, so this relies on the
kernel's `wp_seq` check: a fault that raced with a protect retries.

Benchmarks and tests: `tests/bpf-fault-bench/`.
