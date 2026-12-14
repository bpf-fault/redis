#!/bin/bash
# Correctness of live snapshots: each case takes a live snapshot with VERIFY
# (a stop-the-world oracle image at the same freeze point) under a
# concurrent load, and compares the two images byte for byte with snapcmp.
#
# Cases marked "expect diff" are negative controls: they disable one of the
# kernel features (handle_remove, WP_UNPOPULATED) or run uffd under jemalloc
# purging, and must produce a mismatch, showing the test can detect the bug.
#
# The uffd cases that expect a match can fail: jemalloc zeroes recycled
# memory for calloc() with MADV_DONTNEED, and userfaultfd only reports the
# discard after the page is gone.  They are reported but do not make the
# run fail; a mismatch in any bpf case or a control that matches does.
#
# Each case writes <case>.log and a one-line <case>.result; a case whose
# .result exists is skipped.  summary.txt lists all results.
#
# Env:
#   RESULTS_DIR  output                     (default: ./results/correctness)
#   SCRATCH_DIR  images, about 2 x 3 GB     (default: $RESULTS_DIR/.scratch)
#   ONLY=<case>  run one case (and ignore an existing result for it)
#   TRACE=1      strace madvise/munmap (with stacks) during the snapshot
# Args: [KEYS] [VALSIZE]  (default 150000 x 20000 B, about 3 GB)
set -u -o pipefail

SCRIPT_DIR=$(dirname "$(realpath "$0")")
REPO_ROOT=$(realpath "$SCRIPT_DIR/../..")
R=$REPO_ROOT/src
M=$REPO_ROOT/src/modules/livesnap
OUT=${RESULTS_DIR:-$SCRIPT_DIR/results/correctness}
D=${SCRATCH_DIR:-$OUT/.scratch}
KEYS=${1:-150000}
VAL=${2:-20000}		# >14 KiB: jemalloc large class, DEL frees whole pages
PORT=${PORT:-6400}

for f in "$R/redis-server" "$M/livesnap.so" "$M/snapcmp"; do
	[ -e "$f" ] || { echo "error: $f missing; run setup_experiment.sh" >&2; exit 1; }
done
mkdir -p "$D" "$OUT"

cli() { "$R/redis-cli" -p $PORT "$@"; }

start_redis() {
	sudo pkill -9 -x redis-server; sleep 0.5
	sudo rm -f "$D"/img* "$D"/oracle*
	# rseq off: the kernel rewrites rseq.cpu_id in the main thread's TCB on
	# every migration, which would differ between the oracle dump and the
	# (slightly later) write-protect point.  Not a snapshot error.
	sudo GLIBC_TUNABLES=glibc.pthread.rseq=0 \
		"$R/redis-server" --port $PORT --save "" --appendonly no \
		--jemalloc-bg-thread no --io-threads 1 --protected-mode no \
		--loadmodule "$M/livesnap.so" BUF 2048 THREADS 8 \
		--daemonize yes --logfile "$OUT/redis.log" --dir "$D"
	for _ in $(seq 50); do cli PING >/dev/null 2>&1 && return; sleep 0.1; done
	echo "error: redis did not start (see $OUT/redis.log)" >&2
	exit 1
}

populate() {
	"$R/redis-benchmark" -p $PORT -t set -r $KEYS -n $((KEYS * 2)) -d $VAL \
		-P 16 -c 16 -q >/dev/null 2>&1
}

# Free half the keys and purge, leaving unpopulated holes inside mappings.
make_holes() {
	"$R/redis-benchmark" -p $PORT -r $KEYS -n $KEYS -P 16 -q \
		DEL key:__rand_int__ >/dev/null 2>&1
	cli MEMORY PURGE >/dev/null
}

# Background load during the snapshot: $1 = set | churn
load_start() {
	PIDS=""
	"$R/redis-benchmark" -p $PORT -t set -r $KEYS -n 100000000 -d $VAL \
		-P 8 -c 8 -q >/dev/null 2>&1 &
	PIDS="$PIDS $!"
	if [ "$1" = churn ]; then
		"$R/redis-benchmark" -p $PORT -r $KEYS -n 100000000 -P 8 -c 4 -q \
			DEL key:__rand_int__ >/dev/null 2>&1 &
		PIDS="$PIDS $!"
		( while :; do cli MEMORY PURGE >/dev/null; sleep 0.02; done ) &
		PIDS="$PIDS $!"
	fi
	sleep 1
}

load_stop() {
	kill $PIDS 2>/dev/null; wait $PIDS 2>/dev/null
}

# run_case NAME MODE LOAD PRE EXPECT [OPTS...]
#   LOAD: set | churn (SET + DEL + MEMORY PURGE every 20 ms)
#   PRE:  none | holes (delete half the keys and purge first)
run_case() {
	local name=$1 mode=$2 load=$3 pre=$4 expect=$5; shift 5
	local log=$OUT/$name.log res diff phase tp= verdict
	if [ -n "${ONLY:-}" ]; then
		[ "$ONLY" = "$name" ] || return 0
	elif [ -s "$OUT/$name.result" ]; then
		echo "Skipping $name (already done)"
		return 0
	fi
	echo "Running case: $name"
	start_redis
	populate
	[ "$pre" = holes ] && make_holes
	cli INFO memory | grep -E "^used_memory_rss_human|^used_memory_human" > $log
	load_start $load
	if [ -n "${TRACE:-}" ]; then
		sudo strace -f -k -qq -e trace=madvise,munmap -e signal=none \
			-p $(pgrep -x redis-server) -o $log.strace &
		tp=$!; sleep 1
	fi
	cli LIVESNAP START $mode "$D/img" VERIFY "$D/oracle" "$@" | paste - - >> $log
	while :; do
		phase=$(cli LIVESNAP STATUS | sed -n 2p)
		[ "$phase" = running ] || [ "$phase" = scan_done ] || [ "$phase" = pre ] || break
		sleep 0.1
	done
	load_stop
	[ -n "$tp" ] && { sudo kill $tp; wait $tp 2>/dev/null; }
	cli LIVESNAP STATUS | paste - - >> $log
	"$M/snapcmp" "$D/img" "$D/oracle" -v >> $log 2>&1
	res=$(grep ^RESULT $log)
	diff=$(sed -n 's/.*diff=\([0-9]*\).*/\1/p' <<< "$res")
	local st=$(cli LIVESNAP STATUS | paste - - | awk '$1~/^(rec_wp|rec_remove|rec_unmap|uffd_remove_events|rec_lost|drops)$/{printf "%s=%s ", $1, $2}')
	if [ "$phase" = done ] && [ -n "$diff" ] &&
	   { { [ "$expect" = same ] && [ "$diff" = 0 ]; } ||
	     { [ "$expect" = diff ] && [ "$diff" != 0 ]; }; }; then
		verdict=PASS
	elif [ "$mode" = uffd ] && [ "$expect" = same ] && [ "$phase" = done ]; then
		verdict=UFFD-LOSS	# known uffd limitation, see above
	else
		verdict=FAIL
	fi
	echo "$verdict $name ($mode $*, expect $expect): $res | phase=$phase $st" |
		tee $OUT/$name.result
}

run_case bpf-set        bpf  set   none  same
run_case bpf-churn      bpf  churn none  same
run_case bpf-holes      bpf  set   holes same
run_case bpf-holes-churn bpf churn holes same
run_case uffd-set       uffd set   none  same
run_case uffd-holes     uffd set   holes same
# pre-protect (PRE): protect before the freeze, re-protect dirty pages in it
run_case bpf-pre-set    bpf  set   none  same PRE
run_case bpf-pre-churn  bpf  churn none  same PRE
run_case bpf-pre-holes-churn bpf churn holes same PRE
run_case uffd-pre-set   uffd set   none  same PRE
# negative controls
run_case ctl-bpf-noremove bpf  churn none  diff NOREMOVE
run_case ctl-bpf-nounpop  bpf  set   holes diff NOUNPOP
run_case ctl-uffd-churn   uffd churn none  diff
run_case ctl-uffd-nounpop uffd set   holes diff NOUNPOP
run_case ctl-bpf-pre-nounpop bpf set holes diff PRE NOUNPOP

sudo pkill -9 -x redis-server
sudo rm -f "$D"/img* "$D"/oracle*
cat "$OUT"/*.result > "$OUT/summary.txt"
pass=$(grep -c ^PASS "$OUT/summary.txt")
loss=$(grep -c ^UFFD-LOSS "$OUT/summary.txt")
fail=$(grep -c ^FAIL "$OUT/summary.txt")
echo "=== $pass passed, $fail failed, $loss uffd image(s) lost pages ==="
[ "$fail" = 0 ]
