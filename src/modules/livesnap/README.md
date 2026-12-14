# livesnap: forkless Redis snapshots

A Redis module that snapshots the server's memory without `fork()`. It
write-protects the heap, streams it to an image file from a background
thread while Redis keeps serving, and saves each page's old contents the
first time Redis writes it. The mechanisms below write the same image
format, so they can be compared:

| Mode | Mechanism |
|---|---|
| `uffd` | userfaultfd write protection: a handler thread copies the page and un-protects it while the writer waits. Pages discarded mid-snapshot are lost (`EVENT_REMOVE` arrives after the fact), so jemalloc's decay is turned off for the snapshot. |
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
  drain captured pages, tear down.
- `snapcmp.c`: compares two images page by page.

## Requirements

- A kernel with userfaultfd write protection and
  `UFFD_FEATURE_WP_UNPOPULATED` (6.4+). Root, or unprivileged userfaultfd.

## Build

```sh
make            # livesnap.so and snapcmp; LINUX= points at the kernel tree
```

## Use

```
redis-server --loadmodule ./livesnap.so [BUF <MiB>] [THREADS <n>]

LIVESNAP START <uffd|fork|sync> <image-path>
               [THREADS n] [VERIFY <oracle-path>] [NOUNPOP]
LIVESNAP STATUS
```

- `BUF`: staging memory for saved pages, reserved at load (default 1024 MiB).
- `THREADS`: threads that write-protect the heap inside the freeze
  (default 1).
- `VERIFY`: also write a stop-the-world image at the same freeze point;
  `snapcmp IMAGE ORACLE [-v]` compares the two page by page.
- `NOUNPOP`: do not protect unpopulated pages (a negative control for the
  tests).
- `STATUS` returns the phase (`idle`, `running`, `scan_done`, `done`,
  `failed`) and timing and counter fields.

## How a snapshot runs

1. **Start** (in the command): create the userfaultfd, parse
   `/proc/self/maps`, register the heap ranges.
2. **Freeze** (main thread, between commands): protect the whole heap on
   `THREADS` threads.
3. **Scan** (background thread, 2 MiB chunks): drain saved pages to the
   image, write resident pages not yet saved, un-protect the chunk. A page
   saved before the scanner reaches it is skipped; one saved later
   overwrites the scanner's copy.
4. **Finish**: `fdatasync`, write the header.
