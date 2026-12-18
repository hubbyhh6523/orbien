#!/usr/bin/env bash
# Linux: P0_BIN_DIR=... P1_BIN_DIR=... bash scripts/p2p-benchmark-compare.sh
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=${BENCH_OUT:-$(mktemp -d)}
mkdir -p "$out"
echo "Benchmark logs: $out"
export BENCH_BYTES=${BENCH_BYTES:-16777216} BENCH_ROUNDS=${BENCH_ROUNDS:-200}
unset BENCH_EXTERNAL_SERVER SERVER_ADDR
summary=$out/summary.md
cat >"$summary" <<HEADER
### P2P loopback: P0 (eebdd53) vs P1 (6ccf5ef)

$BENCH_BYTES bytes per path, $BENCH_ROUNDS rounds per connection. Single runs, not LAN/WAN; compare only matching successful rows.

|Concurrency|Build|Exit|Relay|Direct|
|---:|---|---|---|---|
HEADER
failed=0
for level in 1 16 64 256; do
  for version in P0 P1; do
    var=${version}_BIN_DIR
    bin=${!var:-}
    log=$out/$version-$level.log
    rc=0
    if [[ -z $bin || ! -x $bin/orbien || ! -x $bin/orbien-server ]]; then
      echo "Missing executables: $var=$bin" >"$log"
      rc=missing
    else
      BIN_DIR="$bin" BENCH_CONCURRENCY=$level timeout -k 10s 5m \
        bash "$here/p2p-benchmark.sh" >"$log" 2>&1 || rc=$?
    fi
    echo "$version concurrency=$level exit=$rc"
    cat "$log"
    [[ $rc == 0 ]] || failed=1
    row="|$level|$version|$rc|"
    for path in relay direct; do
      result=$(grep "^$path concurrency=$level samples=.* throughput=.* MB/s$" "$log" || true)
      if [[ -z $result ]]; then
        failed=1
        result=missing
        if grep -qx "measuring $path concurrency=$level" "$log"; then result=failed; fi
      fi
      row+="$result|"
    done
    echo "$row" >>"$summary"
  done
done
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then cat "$summary" >>"$GITHUB_STEP_SUMMARY"; fi
exit "$failed"
