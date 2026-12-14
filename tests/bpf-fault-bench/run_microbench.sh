#!/bin/bash
# Microbenchmarks behind the snapshot results:
#
#   wpbench     time to make a populated region copy-on-write (fork) or
#               write-protected (mprotect, uffd, bpf_fault) on 1..16
#               threads: the cost of a freeze that protects the whole heap
#   faultbench  cost of the first write to a protected page, for each
#               mechanism the livesnap module uses (fork COW, uffd handler
#               thread, bpf_fault program), with 1 and 8 writers
#
# Outputs that exist are skipped.
#
# Env: RESULTS_DIR (default ./results/micro), WP_GIB (default 16),
#      FAULT_GIB (default 1)
set -u -o pipefail

SCRIPT_DIR=$(dirname "$(realpath "$0")")
K=$SCRIPT_DIR/kernel
OUT=${RESULTS_DIR:-$SCRIPT_DIR/results/micro}
WP_GIB=${WP_GIB:-16}
FAULT_GIB=${FAULT_GIB:-1}

for f in wpbench faultbench; do
	[ -x "$K/$f" ] || { echo "error: $K/$f missing; run setup_experiment.sh" >&2; exit 1; }
done
mkdir -p "$OUT"

run() {	# name command...
	local name=$1; shift
	if [ -s "$OUT/$name.txt" ]; then
		echo "Skipping $name (already done)"
		return
	fi
	echo "Running microbenchmark: $name"
	sudo "$@" > "$OUT/$name.txt.tmp" 2>&1 || { cat "$OUT/$name.txt.tmp"; exit 1; }
	mv "$OUT/$name.txt.tmp" "$OUT/$name.txt"
	cat "$OUT/$name.txt"
}

run wpbench "$K/wpbench" $WP_GIB 1 4 8 16
run faultbench-1 "$K/faultbench" $FAULT_GIB 1
run faultbench-8 "$K/faultbench" $FAULT_GIB 8
