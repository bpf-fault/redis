#!/bin/bash
# Snapshot performance: Redis under a memtier load, one snapshot per run,
# for each mode:
#   rdb      stock BGSAVE (fork + RDB serialization; the real-world baseline)
#   fork     livesnap: fork + raw memory image (the same image as uffd/bpf,
#            so it isolates fork/COW from RDB encoding)
#   uffd     livesnap with userfaultfd write protection
#   bpf      livesnap with bpf_fault write protection (+ handle_remove)
#   bpf1     bpf with a single-threaded freeze
#   uffdpre, bpfpre    pre-protect while Redis runs; the freeze only
#            re-protects pages written since (LIVESNAP START ... PRE),
#            one protecting thread
#   uffdpre8, bpfpre8  the same with 8 protecting threads
# Without PRE, uffd and bpf write-protect the heap inside the freeze on 8
# threads (the module's THREADS load argument).
#
# Per run it records memtier's JSON (100 ms time series), LIVESNAP STATUS
# and INFO persistence (<run>.meta), and a 50 ms sampler of the Redis
# cgroup's memory.stat and cpu.stat (<run>.mem).  A run whose .meta exists
# is skipped, so an interrupted benchmark resumes where it stopped.
# analyze.py summarizes the results.
#
# Env:
#   RESULTS_DIR  per-run output        (default: ./results/perf)
#   SCRATCH_DIR  snapshot images; needs about the dataset size free
#                                      (default: $RESULTS_DIR/.scratch)
#   SIZES        dataset sizes in GiB  (default: "4 16 32")
#   MODES        see above             (default: "rdb fork uffd bpf uffdpre bpfpre")
#   WORKLOADS    uniform | gauss | writes | resize   (default: uniform)
#   ITERATIONS   runs per configuration (default: 3)
#   RATE         requests/s per connection; 32 connections (default: 1200,
#                about half of capacity on a c6525-25g)
#   REDIS_CPUS, MEMTIER_CPUS  CPU lists (default: 0-7, 8-15)
#
# Requires: the bpf-fault kernel, memtier_benchmark (bpf-fault fork, for
# --stats-interval), sudo, cgroup v2 + systemd, Redis and the livesnap
# module built (setup_experiment.sh).
set -u -o pipefail

SCRIPT_DIR=$(dirname "$(realpath "$0")")
REPO_ROOT=$(realpath "$SCRIPT_DIR/../..")
R=$REPO_ROOT/src
M=$REPO_ROOT/src/modules/livesnap
OUT=${RESULTS_DIR:-$SCRIPT_DIR/results/perf}
D=${SCRATCH_DIR:-$OUT/.scratch}
SIZES=${SIZES:-"4 16 32"}
MODES=${MODES:-"rdb fork uffd bpf uffdpre bpfpre"}
WORKLOADS=${WORKLOADS:-uniform}
ITER=${ITERATIONS:-3}
RATE=${RATE:-1200}
PRE=${PRE:-10}			# seconds of load before the snapshot
POST=${POST:-10}		# and after it completes
VAL=1024
PORT=${PORT:-6400}
REDIS_CPUS=${REDIS_CPUS:-0-7}
MT_CPUS=${MEMTIER_CPUS:-8-15}
UNIT=redissnap
CG=/sys/fs/cgroup/system.slice/$UNIT.scope
FAILED=0

for f in "$R/redis-server" "$M/livesnap.so"; do
	[ -e "$f" ] || { echo "error: $f missing; run setup_experiment.sh" >&2; exit 1; }
done
command -v memtier_benchmark >/dev/null ||
	{ echo "error: memtier_benchmark not installed" >&2; exit 1; }
mkdir -p "$D" "$OUT"

cli() { "$R/redis-cli" -p $PORT "$@"; }
now() { date +%s.%N; }

stop_redis() {
	sudo pkill -9 -x redis-server
	sudo systemctl stop $UNIT.scope 2>/dev/null
	# a big heap takes a while to free: wait until the scope is really gone
	while pgrep -x redis-server >/dev/null ||
	      systemctl is-active --quiet $UNIT.scope ||
	      [ -d $CG ]; do sleep 0.5; done
	sudo systemctl reset-failed $UNIT.scope 2>/dev/null
}

start_redis() {
	stop_redis
	sudo systemd-run --quiet --scope --unit=$UNIT -p MemoryAccounting=yes \
		taskset -c $REDIS_CPUS "$R/redis-server" --port $PORT \
		--save "" --appendonly no --protected-mode no \
		--rdbcompression yes --dir "$D" --dbfilename dump.rdb \
		--loadmodule "$M/livesnap.so" BUF 2048 THREADS 8 \
		--logfile "$OUT/redis.log" &
	for _ in $(seq 100); do cli PING >/dev/null 2>&1 && return; sleep 0.1; done
	echo "error: redis did not start (see $OUT/redis.log)" >&2
	exit 1
}

populate() {	# $1 = keys
	taskset -c $MT_CPUS memtier_benchmark -p $PORT --protocol=redis -t 8 -c 4 \
		--pipeline=32 --ratio=1:0 --key-pattern=P:P --key-minimum=1 \
		--key-maximum=$1 -d $VAL --requests=allkeys --hide-histogram \
		>/dev/null 2>&1
}

sampler() {	# $1 = output file; runs until killed
	while :; do
		printf "%s %s %s\n" "$(now)" \
			"$(awk '$1~/^(anon|shmem|kernel|file)$/{printf "%s=%s ",$1,$2}' $CG/memory.stat)" \
			"$(awk '$1=="usage_usec"{print "cpu_us="$2}' $CG/cpu.stat)"
		sleep 0.05
	done > "$1"
}

wait_done() {	# $1 = mode; prints seconds waited
	local t0=$(now) p
	while :; do
		if [ "$1" = rdb ]; then
			[ "$(cli INFO persistence | tr -d '\r' | sed -n 's/^rdb_bgsave_in_progress://p')" = 0 ] && break
		else
			p=$(cli LIVESNAP STATUS | sed -n 2p)
			[ "$p" = running ] || [ "$p" = scan_done ] || [ "$p" = pre ] || break
		fi
		sleep 0.05
	done
	echo "$(now) - $t0" | bc
}

run_name() { echo "s$1-$2-$3-$4"; }	# size workload mode iter

one_run() {	# size workload iter mode keys
	local size=$1 wl=$2 it=$3 mode=$4 keys=$5
	local name=$(run_name $size $wl $mode $it)
	local tag=$OUT/$name
	local kp=R:R ratio=1:1 rate="--rate-limiting=$RATE" dsz="-d $VAL"
	[ "$wl" = gauss ] && kp=G:G
	# writes: SET-only, unthrottled (stresses the COW / WP-fault path)
	[ "$wl" = writes ] && ratio=1:0 && rate=
	# resize: SET-only, unthrottled, sizes 256..2048 B: allocations move
	# between jemalloc size classes, so freed pages get purged
	[ "$wl" = resize ] && ratio=1:0 && rate= && dsz="--data-size-range=256-2048"
	echo "Running config: $name"
	sudo rm -f "$D/img" "$D/dump.rdb"
	sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
	cli CONFIG RESETSTAT >/dev/null
	sampler $tag.mem & local SP=$!
	# generous test time; memtier is stopped POST s after the snapshot ends
	local t_mt=$(now)
	taskset -c $MT_CPUS memtier_benchmark -p $PORT --protocol=redis -t 8 -c 4 \
		--ratio=$ratio --key-pattern=$kp --key-minimum=1 --key-maximum=$keys \
		$dsz $rate --test-time=600 --stats-interval=0.1 \
		--hide-histogram --json-out-file=$tag.json >$tag.memtier 2>&1 &
	local MP=$!
	sleep $PRE
	local t_snap=$(now)
	case $mode in
	rdb)	cli BGSAVE > $tag.reply ;;
	bpfpre8|uffdpre8)
		cli LIVESNAP START ${mode%pre8} "$D/img" PRE THREADS 8 | paste - - > $tag.reply ;;
	bpfpre|uffdpre)
		cli LIVESNAP START ${mode%pre} "$D/img" PRE | paste - - > $tag.reply ;;
	bpf1)	cli LIVESNAP START bpf "$D/img" THREADS 1 | paste - - > $tag.reply ;;
	*)	cli LIVESNAP START $mode "$D/img" | paste - - > $tag.reply ;;
	esac
	local waited=$(wait_done $mode)
	local t_done=$(now)
	sleep $POST
	kill -INT $MP; wait $MP
	kill $SP; wait $SP 2>/dev/null
	{
		echo "mode $mode"; echo "size_gib $size"; echo "workload $wl"
		echo "iter $it"; echo "keys $keys"; echo "rate_per_conn $RATE"
		echo "t_memtier_start $t_mt"; echo "t_snapshot $t_snap"
		echo "t_done $t_done"; echo "waited_s $waited"
		cli INFO persistence | tr -d '\r' | grep -E "^(latest_fork_usec|rdb_last_bgsave_status|rdb_last_cow_size|current_fork_perc)" | tr ':' ' '
		cli INFO stats | tr -d '\r' | grep -E "^(total_forks|latest_fork_usec)" | tr ':' ' '
		[ "$mode" != rdb ] && cli LIVESNAP STATUS | paste - -
		ls -l "$D/img" "$D/dump.rdb" 2>/dev/null | awk '{print "file_bytes "$5}'
	} > $tag.meta.tmp
	# a run that did not complete is kept aside and retried next time
	if grep -q ERR $tag.reply ||
	   { [ "$mode" = rdb ] && ! grep -q "rdb_last_bgsave_status ok" $tag.meta.tmp; } ||
	   { [ "$mode" != rdb ] && ! grep -qP "^phase\tdone" $tag.meta.tmp; }; then
		mv $tag.meta.tmp $tag.failed
		echo "error: $name did not complete: $(tr '\n\t' '  ' < $tag.reply)"
		FAILED=1
		return
	fi
	mv $tag.meta.tmp $tag.meta
	echo "  $name: $(tr '\n\t' '  ' < $tag.reply) waited ${waited}s"
}

sudo swapoff -a
for size in $SIZES; do
	keys=$(( size * 1024 * 1024 * 1024 / 1400 ))
	todo=""
	for wl in $WORKLOADS; do
		for it in $(seq 1 $ITER); do
			for mode in $MODES; do
				name=$(run_name $size $wl $mode $it)
				if [ -s "$OUT/$name.meta" ]; then
					echo "Skipping $name (already done)"
				else
					todo="$todo $wl:$it:$mode"
				fi
			done
		done
	done
	[ -n "$todo" ] || continue
	start_redis
	echo "Populating ${size} GiB ($keys keys)"
	populate $keys
	cli INFO memory | tr -d '\r' | grep -E "^(used_memory_human|used_memory_rss_human)"
	for t in $todo; do
		IFS=: read -r wl it mode <<< "$t"
		one_run $size $wl $it $mode $keys
	done
done
stop_redis
sudo rm -f "$D/img" "$D/dump.rdb"
exit $FAILED
