# Build the livesnap module and snapcmp.  Run on the bpf-fault kernel: the
# BPF program is compiled against the running kernel's BTF.
#
# LINUX: the bpf-fault kernel tree (for its UAPI headers).  By
# default the sibling submodule in the bpf-fault artifact repo.
REDIS_ROOT := $(abspath ../../..)
LINUX ?= $(abspath $(REDIS_ROOT)/../linux)
BPFTOOL ?= /usr/local/sbin/bpftool
# hidden: the module's internal symbols must not bind to redis-server's
CFLAGS := -O2 -g -Wall -fPIC -fvisibility=hidden \
	  -I$(LINUX)/tools/include/uapi -I/usr/local/include \
	  -I$(REDIS_ROOT)/src -I.
LIBBPF := -L/usr/local/lib64 -Wl,-rpath,/usr/local/lib64 -lbpf -lelf -lz
SRCS := livesnap.c backend_uffd.c backend_bpf.c

all: livesnap.so snapcmp

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

snap.bpf.o: snap.bpf.c snap_rec.h vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/local/include -I. -c $< -o $@

snap.skel.h: snap.bpf.o
	$(BPFTOOL) gen skeleton $< name snap_bpf > $@

livesnap.so: $(SRCS) livesnap.h snap_rec.h snap.skel.h
	$(CC) $(CFLAGS) -shared $(SRCS) -o $@ $(LIBBPF) -lpthread -ldl

snapcmp: snapcmp.c snap_rec.h
	$(CC) -O2 -g -Wall -I$(LINUX)/tools/include/uapi -I. $< -o $@

clean:
	rm -f livesnap.so snapcmp snap.bpf.o snap.skel.h vmlinux.h

.PHONY: all clean
