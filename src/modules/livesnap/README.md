# livesnap: raw memory snapshots of Redis

A Redis module that writes a raw image of the server's memory, so that
snapshot mechanisms can be compared on the same image format. This version
has the two reference mechanisms:

| Mode | Mechanism |
|---|---|
| `fork` | `RedisModule_Fork`: the child writes the image (copy-on-write). |
| `sync` | stop the world and write everything. |

The image is a raw copy of the process's private writable memory (anonymous
`rw-p` mappings and the executable's `.data`), not an RDB file: the module
exists to compare snapshot mechanisms, not to replace RDB.

## Build

```sh
make            # livesnap.so and snapcmp
```

## Use

```
redis-server --loadmodule ./livesnap.so

LIVESNAP START <fork|sync> <image-path>
LIVESNAP STATUS
```

- `STATUS` returns the phase (`idle`, `running`, `done`, `failed`) and
  timing and counter fields.
- `snapcmp IMAGE OTHER [-v]` compares two images page by page.
