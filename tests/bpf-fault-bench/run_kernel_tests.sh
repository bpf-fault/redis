#!/bin/bash
# Kernel tests for the bpf_fault features the livesnap module relies on:
#
#   rmtest    handle_remove and BPF_FAULT_FLAG_WP_UNPOPULATED: a scripted
#             sequence of writes, madvise() and munmap() on a protected
#             region, checking the exact events the BPF program sees
#             (72 checks).
#   racetest  the pre-protect race: a WP fault must not clear the
#             write-protect bit after user space re-protected the page
#             (the kernel's wp_seq check).  Runs with full preemption,
#             without which the race is too rare to show; the previous
#             preemption mode is restored afterwards.
#
# A test whose output exists is skipped.
#
# Env: RESULTS_DIR (default ./results/kernel), RACE_SECONDS (default 30),
#      RACE_RUNS per configuration (default 2)
set -u -o pipefail

SCRIPT_DIR=$(dirname "$(realpath "$0")")
K=$SCRIPT_DIR/kernel
OUT=${RESULTS_DIR:-$SCRIPT_DIR/results/kernel}
RACE_SECONDS=${RACE_SECONDS:-30}
RACE_RUNS=${RACE_RUNS:-2}
PREEMPT=/sys/kernel/debug/sched/preempt
FAILED=0

for f in rmtest racetest; do
	[ -x "$K/$f" ] || { echo "error: $K/$f missing; run setup_experiment.sh" >&2; exit 1; }
done
mkdir -p "$OUT"

if grep -q "^=== .* passed" "$OUT/rmtest.txt" 2>/dev/null; then
	echo "Skipping rmtest (already done)"
else
	echo "Running kernel test: rmtest"
	sudo "$K/rmtest" > "$OUT/rmtest.txt" 2>&1 || FAILED=1
	tail -1 "$OUT/rmtest.txt"
fi

restore_preempt() {
	[ -n "${ORIG_PREEMPT:-}" ] &&
		echo "$ORIG_PREEMPT" | sudo tee $PREEMPT >/dev/null
}

# pages writers cpus: few pages and oversubscribed CPUs make preemption
# inside the fault path likely
RACE_CFGS="64:8:0-7 16:32:0-3"

if [ -s "$OUT/racetest.txt" ] && ! grep -q "^error" "$OUT/racetest.txt"; then
	# one line per run, as when running, so progress counts match
	for cfg in $RACE_CFGS; do
		for i in $(seq 1 $RACE_RUNS); do
			echo "Skipping racetest ${cfg%%:*} pages, run $i (already done)"
		done
	done
else
	: > "$OUT/racetest.txt"
	if sudo test -w $PREEMPT; then
		# the current mode is shown in parentheses
		ORIG_PREEMPT=$(sudo cat $PREEMPT | grep -o '([a-z]*)' | tr -d '()')
		trap restore_preempt EXIT
		echo full | sudo tee $PREEMPT >/dev/null
	else
		echo "warning: cannot set full preemption ($PREEMPT); the race may not show" |
			tee -a "$OUT/racetest.txt"
	fi
	for cfg in $RACE_CFGS; do
		IFS=: read -r pages writers cpus <<< "$cfg"
		set -- $pages $writers $cpus
		for i in $(seq 1 $RACE_RUNS); do
			echo "Running kernel test: racetest $1 pages, $2 writers ($i/$RACE_RUNS)"
			echo "pages $1 writers $2 cpus $3 run $i" >> "$OUT/racetest.txt"
			if ! sudo taskset -c $3 "$K/racetest" $1 $2 $RACE_SECONDS \
					>> "$OUT/racetest.txt" 2>&1; then
				echo "error: racetest found pages left writable" >> "$OUT/racetest.txt"
				FAILED=1
			fi
			tail -1 "$OUT/racetest.txt"
		done
	done
	restore_preempt
	trap - EXIT
fi
exit $FAILED
