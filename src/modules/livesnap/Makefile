# Build the livesnap module and snapcmp.
#
# LINUX: a kernel tree with the userfaultfd WP UAPI (for its headers).  By
# default the sibling submodule in the bpf-fault artifact repo.
REDIS_ROOT := $(abspath ../../..)
LINUX ?= $(abspath $(REDIS_ROOT)/../linux)
# hidden: the module's internal symbols must not bind to redis-server's
CFLAGS := -O2 -g -Wall -fPIC -fvisibility=hidden \
	  -I$(LINUX)/tools/include/uapi \
	  -I$(REDIS_ROOT)/src -I.
SRCS := livesnap.c backend_uffd.c

all: livesnap.so snapcmp

livesnap.so: $(SRCS) livesnap.h snap_rec.h
	$(CC) $(CFLAGS) -shared $(SRCS) -o $@ -lpthread -ldl

snapcmp: snapcmp.c snap_rec.h
	$(CC) -O2 -g -Wall -I$(LINUX)/tools/include/uapi -I. $< -o $@

clean:
	rm -f livesnap.so snapcmp

.PHONY: all clean
