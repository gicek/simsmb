#!/bin/sh
# Run fuzz targets in parallel: ./run.sh SECONDS TARGET...  (all targets when none are given).
# Each target uses corpus/<target> (generated, ignored by git) seeded from seeds/<target>; logs go to
# artifacts/logs/<target>.log and crashes to artifacts/<target>/.
set -eu
cd "$(dirname "$0")"
seconds=${1:-300}
[ $# -gt 0 ] && shift
targets=${*:-$(cargo +nightly fuzz list)}
cargo +nightly fuzz build
# Run the binaries directly: concurrent `cargo fuzz run` invocations race on the build directory.
bin="target/$(rustc +nightly -vV | sed -n 's/^host: //p')/release"
mkdir -p artifacts/logs
for t in $targets; do
    mkdir -p "corpus/$t" "artifacts/$t"
    "$bin/$t" -artifact_prefix="artifacts/$t/" -max_total_time="$seconds" -rss_limit_mb=2048 -timeout=5 \
        -print_final_stats=1 "corpus/$t" "seeds/$t" >"artifacts/logs/$t.log" 2>&1 &
done
wait
for t in $targets; do
    printf '%-20s %s\n' "$t" "$(grep -E 'stat::number_of_executed_units|Done [0-9]+ runs' "artifacts/logs/$t.log" | tail -1)"
done
