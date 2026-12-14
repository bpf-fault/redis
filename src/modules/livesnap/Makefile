# Build the livesnap module and snapcmp.
#
# LINUX: a kernel tree with the userfaultfd WP UAPI (for its headers).  By
# default the sibling submodule in the bpf-fault artifact repo.
REDIS_ROOT := $(abspath ../../..)
LINUX ?= $(abspath $(REDIS_ROOT)/../linux)
CFLAGS := -O2 -g -Wall -fPIC -I$(LINUX)/tools/include/uapi \
	  -I$(REDIS_ROOT)/src -I.

all: livesnap.so snapcmp

livesnap.so: livesnap.c snap_rec.h
	$(CC) $(CFLAGS) -shared $< -o $@ -lpthread -ldl

snapcmp: snapcmp.c snap_rec.h
	$(CC) -O2 -g -Wall -I$(LINUX)/tools/include/uapi -I. $< -o $@

clean:
	rm -f livesnap.so snapcmp

.PHONY: all clean
