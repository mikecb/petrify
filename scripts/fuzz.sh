#!/usr/bin/env bash
# Fuzzes every target in fuzz/ for a short time each, starting from the test
# fixtures. Needs a nightly compiler and cargo-fuzz:
#
#	rustup toolchain install nightly && cargo install cargo-fuzz
#	scripts/fuzz.sh 600     # seconds per target; the default is 60
set -euo pipefail
cd "$(dirname "$0")/.."

seconds=${1:-60}
fixtures=tests/fixtures

# seed TARGET BYTE FILE: a fixture as a seed, behind the byte that tells the
# target which format it is. The workloads target reads one format, so it has
# no such byte.
seed() {
	mkdir -p "fuzz/corpus/$1"
	if [ -n "$2" ]; then
		{ printf "%b" "\\x0$2"; cat "$fixtures/$3"; } >"fuzz/corpus/$1/seed-$3"
	else
		cp "$fixtures/$3" "fuzz/corpus/$1/seed-$3"
	fi
}
seed cloud 0 cloudtrail.json
seed cloud 1 gcp-audit.json
seed cloud 2 azure-activity.json
seed cloud 3 k8s-audit-rbac.log
seed network 0 aws-flow.log
seed network 1 gcp-flow.jsonl
seed network 2 azure-flow.json
seed network 2 azure-nsg-flow.json
seed network 3 netflow.csv
seed syscalls 0 strace.log
seed syscalls 1 audit.log
seed workloads "" k8s-audit.log

for target in $(cargo +nightly fuzz list); do
	echo "==> $target (${seconds}s)"
	cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -max_len=65536 -timeout=20 -print_final_stats=1 2>&1 |
		grep -E 'panicked|ERROR: |SUMMARY|^stat::number_of_executed_units|Test unit written' || true
	if ls "fuzz/artifacts/$target"/* >/dev/null 2>&1; then
		echo "$target failed; the input is in fuzz/artifacts/$target"
		exit 1
	fi
done
