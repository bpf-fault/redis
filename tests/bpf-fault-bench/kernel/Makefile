# Kernel-level tests and microbenchmarks for the bpf_fault features the
# livesnap module uses.  Run on the bpf-fault kernel.
#
#   rmtest      functional test of handle_remove and WP_UNPOPULATED
#   racetest    the WP fault / re-protect race (kernel wp_seq check)
#   wpbench     cost of write-protecting a large region (the freeze)
#   faultbench  cost of one protected first write, per mechanism
REDIS_ROOT := $(abspath ../../..)
LINUX ?= $(abspath $(REDIS_ROOT)/../linux)
BPFTOOL ?= /usr/local/sbin/bpftool
LIVESNAP := $(REDIS_ROOT)/src/modules/livesnap
CFLAGS := -O2 -g -Wall -I$(LINUX)/tools/include/uapi -I/usr/local/include -I.
LDLIBS := -L/usr/local/lib64 -Wl,-rpath,/usr/local/lib64 -lbpf -lelf -lz -lpthread

all: rmtest racetest wpbench faultbench

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

%.bpf.o: %.bpf.c vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/local/include -I. -c $< -o $@

%.skel.h: %.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

rmtest: rmtest.c rmtest.skel.h
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

racetest: racetest.c racetest.skel.h
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

# wpbench reuses rmtest's BPF program (any fault_ops link will do)
wpbench: wpbench.c rmtest.skel.h
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

# faultbench loads the livesnap module's own BPF program
$(LIVESNAP)/snap.skel.h:
	$(MAKE) -C $(LIVESNAP) snap.skel.h

faultbench: faultbench.c $(LIVESNAP)/snap.skel.h
	$(CC) $(CFLAGS) -I$(LIVESNAP) $< -o $@ $(LDLIBS)

clean:
	rm -f rmtest racetest wpbench faultbench *.bpf.o *.skel.h vmlinux.h

.PHONY: all clean
