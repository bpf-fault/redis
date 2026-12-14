#!/bin/bash
# Build Redis, the livesnap snapshot module and its tests, and check that
# the running kernel supports what the module needs.
#
# Phases (each announced on stdout for the caller's progress filter):
#   1. Install build dependencies
#   2. Build Redis
#   3. Build the livesnap module (BPF skeleton needs bpftool + the
#      bpf-fault kernel's BTF)
#   4. Build the kernel tests and microbenchmarks
#   5. Verify kernel support (rmtest: handle_remove, WP_UNPOPULATED)
#   6. Smoke test: a verified bpf_fault snapshot of a small dataset
#
# Flags: --skip-deps --skip-build --no-smoke-test
set -eu -o pipefail

SCRIPT_DIR=$(dirname "$(realpath "$0")")
REPO_ROOT=$(realpath "$SCRIPT_DIR/../..")
MODULE_DIR="$REPO_ROOT/src/modules/livesnap"
KTEST_DIR="$SCRIPT_DIR/kernel"

SKIP_DEPS=0
SKIP_BUILD=0
SMOKE_TEST=1
for arg in "$@"; do
	case "$arg" in
	--skip-deps) SKIP_DEPS=1 ;;
	--skip-build) SKIP_BUILD=1 ;;
	--no-smoke-test) SMOKE_TEST=0 ;;
	*) echo "unknown flag: $arg" >&2; exit 1 ;;
	esac
done

if [ "$SKIP_DEPS" = 1 ]; then
	echo "Skipping build dependencies"
else
	echo "Installing build dependencies"
	sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
		build-essential pkg-config clang llvm libelf-dev zlib1g-dev \
		bc strace > /dev/null
fi

if [ "$SKIP_BUILD" = 1 ] && [ -x "$REPO_ROOT/src/redis-server" ]; then
	echo "Skipping Redis build"
else
	echo "Building Redis"
	make -C "$REPO_ROOT" -j"$(nproc)" > "$REPO_ROOT/build.log" 2>&1 || {
		tail -20 "$REPO_ROOT/build.log"
		exit 1
	}
fi

# The module and the tests are compiled against the running kernel's BTF
# and the bpf-fault libbpf (installed to /usr/local by install_kernel.sh).
if [ ! -e /sys/kernel/btf/vmlinux ]; then
	echo "error: /sys/kernel/btf/vmlinux missing; boot the bpf-fault kernel" >&2
	exit 1
fi
if [ ! -e /usr/local/lib64/libbpf.so ] || [ ! -x /usr/local/sbin/bpftool ]; then
	echo "error: bpf-fault libbpf/bpftool not found; run install_kernel.sh first" >&2
	exit 1
fi
# (grep reads the whole dump: with -q, bpftool would die of SIGPIPE and
# pipefail would report the match as a failure)
if ! /usr/local/sbin/bpftool btf dump file /sys/kernel/btf/vmlinux format c |
		grep "handle_remove" > /dev/null; then
	echo "error: the running kernel has no fault_ops.handle_remove;" \
		"boot a bpf-fault kernel built from the bpf-fault-remove branch" >&2
	exit 1
fi

if [ "$SKIP_BUILD" = 1 ] && [ -e "$MODULE_DIR/livesnap.so" ]; then
	echo "Skipping livesnap module build"
else
	echo "Building the livesnap module"
	make -C "$MODULE_DIR" clean > /dev/null
	make -C "$MODULE_DIR"
fi

if [ "$SKIP_BUILD" = 1 ] && [ -x "$KTEST_DIR/rmtest" ]; then
	echo "Skipping kernel test build"
else
	echo "Building kernel tests and microbenchmarks"
	make -C "$KTEST_DIR" clean > /dev/null
	make -C "$KTEST_DIR"
fi

echo "Verifying kernel support (rmtest)"
if ! sudo "$KTEST_DIR/rmtest" > "$KTEST_DIR/rmtest.log" 2>&1; then
	grep -E "FAIL|===" "$KTEST_DIR/rmtest.log" >&2 || tail "$KTEST_DIR/rmtest.log" >&2
	echo "error: rmtest failed; is the kernel built from bpf-fault-remove?" >&2
	exit 1
fi
tail -1 "$KTEST_DIR/rmtest.log"

if [ "$SMOKE_TEST" = 1 ]; then
	echo "Running smoke test"
	SMOKE=$(mktemp -d /tmp/livesnap-smoke.XXXXXX)
	PORT=6499
	cli() { "$REPO_ROOT/src/redis-cli" -p $PORT "$@"; }
	cleanup() {
		cli SHUTDOWN NOSAVE > /dev/null 2>&1 || true
		sleep 0.5
		sudo rm -rf "$SMOKE"
	}
	trap cleanup EXIT
	sudo GLIBC_TUNABLES=glibc.pthread.rseq=0 "$REPO_ROOT/src/redis-server" \
		--port $PORT --save "" --appendonly no --daemonize yes \
		--jemalloc-bg-thread no --dir "$SMOKE" --logfile "$SMOKE/redis.log" \
		--loadmodule "$MODULE_DIR/livesnap.so" BUF 256
	for _ in $(seq 50); do cli PING > /dev/null 2>&1 && break; sleep 0.1; done
	"$REPO_ROOT/src/redis-benchmark" -p $PORT -t set -r 20000 -n 40000 \
		-d 20000 -P 16 -q > /dev/null
	cli LIVESNAP START bpf "$SMOKE/img" VERIFY "$SMOKE/oracle" > /dev/null
	for _ in $(seq 600); do
		case $(cli LIVESNAP STATUS | sed -n 2p) in
		running|scan_done|pre) sleep 0.1 ;;
		*) break ;;
		esac
	done
	res=$(sudo "$MODULE_DIR/snapcmp" "$SMOKE/img" "$SMOKE/oracle" | grep ^RESULT)
	echo "  $res"
	if ! grep -q " diff=0 " <<< "$res "; then
		echo "error: smoke-test snapshot differs from its oracle" >&2
		exit 1
	fi
else
	echo "Skipping smoke test"
fi

echo "Redis snapshot benchmark setup complete."
