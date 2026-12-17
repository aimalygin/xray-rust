#!/bin/bash
# Re-evaluate the ten headline workloads from the previous three-engine report.
set -euo pipefail
export LC_ALL=C TZ=UTC
unset CDPATH BASH_ENV ENV
ulimit -n 8192
: "${CANDIDATE:?}" "${REV:?}" "${REF:?}" "${COMPARATORS:?}" "${REL:?}"
cd "$CANDIDATE"
test "$(git -C "$CANDIDATE" rev-parse HEAD)" = "$REV"
test -z "$(git -C "$CANDIDATE" status --porcelain)"
raw_root=$REL/three-engine
test "$REV" = 166e1537fc4fe1bd0e7a54f09a10cb5963c751bc
frozen=$REL/perf
for engine in cand harness; do
  jq -e --arg sha "$REV" '.commit==$sha and .isolated_target==true' "$frozen/build/$engine.json" > /dev/null
done
xray_bench_binary=$frozen/bin/harness
xray_bench_sha256=$(jq -r .sha256 "$frozen/build/harness.json")
xray_rust_revision=$REV
xray_rust_binary=$frozen/bin/cand
xray_rust_sha256=$(jq -r .sha256 "$frozen/build/cand.json")
xray_core_version=v26.11.9
xray_core_revision=676eaf66f8f05d4d558ee7a74b4736623d3feeb9
xray_core_binary=$REF
xray_core_sha256=d79f88c264fc0bde087d7b5506aaa69b2fa8e741a63fc6c24859cf1df446f555
test ! -e "$raw_root"
sing_box_dir=$COMPARATORS/sing-box
sing_box_tag=v1.14.4
sing_box_revision=c005f35300ce76427dc285481ec5695f5b179cd2
sing_box_build_tags=with_gvisor,with_utls,badlinkname,tfogo_checklinkname0
sing_box_binary=$COMPARATORS/bin/sing-box-v1.14.4
sing_box_sha256=b163d69ea5a31bdffc40e2d49415330d383ca6399d6b19c1935eb7cb896577b5
geodata_dir=$COMPARATORS/geodata
geoip_sha256=b71d1999439dde2de2d2b6844a2befa50c50211ff739785c005ca7c230a17d6a
geosite_sha256=d6787cf3d08b86402640e8c2a7a18c8d64b31944ffa5274d8a6e154c8f3ddc07

require_sha256() {
  test "$(/usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}')" = "$2"
}

test "$(/usr/bin/git -C "$sing_box_dir" rev-parse --verify HEAD)" = "$sing_box_revision"
test "$(/usr/bin/git -C "$sing_box_dir" describe --tags --exact-match)" = "$sing_box_tag"
require_sha256 "$xray_bench_binary" "$xray_bench_sha256"
require_sha256 "$xray_rust_binary" "$xray_rust_sha256"
require_sha256 "$xray_core_binary" "$xray_core_sha256"
require_sha256 "$sing_box_binary" "$sing_box_sha256"
require_sha256 "$geodata_dir/geoip.dat" "$geoip_sha256"
require_sha256 "$geodata_dir/geosite.dat" "$geosite_sha256"

# sing-box: go1.27.3, in $sing_box_dir:
#   go build -tags "$sing_box_build_tags" -o "$sing_box_binary" ./cmd/sing-box
# geodata: scripts/fetch-geodata.sh --output-dir "$geodata_dir"

base=(--xray-rust-bin "$xray_rust_binary" --xray-core-bin "$xray_core_binary" --no-auto-build)
sing=(--sing-box-bin "$sing_box_binary" --sing-box-dir "$sing_box_dir")
mkdir "$raw_root"
bench() {
  printf "Start %s " "$(date -u +%FT%TZ)"
  printf "%s " "$@"
  echo
  "$xray_bench_binary" "$@"
}

bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload idle --duration-ms 5000 \
  --out-dir "$raw_root/base-idle"
bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload many-idle-flows --connections 100 \
  --duration-ms 5000 --out-dir "$raw_root/base-flows-100"
# Space the 1,000-flow cases to let sockets expire.
for engine in xray-rust xray-core sing-box; do
  sleep 90
  case "$engine" in
    sing-box) bins=("${sing[@]}") ;;
    *) bins=(--xray-rust-bin "$xray_rust_binary" --xray-core-bin "$xray_core_binary") ;;
  esac
  bench run --engine "$engine" "${bins[@]}" --no-auto-build --runs 5 --workload many-idle-flows \
    --connections 1000 --duration-ms 5000 --out-dir "$raw_root/base-flows-1000-$engine"
done
bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload tcp-freedom --connections 1 \
  --iterations 1000 --payload-size 1024 --out-dir "$raw_root/base-tcp"
bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload udp-freedom --connections 1 \
  --iterations 1000 --payload-size 512 --out-dir "$raw_root/base-udp"
sleep 90
bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload reconnect-burst --connections 16 \
  --iterations 25 --out-dir "$raw_root/base-reconnect-retry"
sleep 90
bench compare "${base[@]}" --skip-sing-box --runs 5 --workload reality-vision-xudp \
  --connections 1 --iterations 1000 --payload-size 512 --out-dir "$raw_root/base-reality-xudp"
bench compare "${base[@]}" "${sing[@]}" --runs 5 --workload tcp-bulk-throughput --connections 1 \
  --iterations 2048 --payload-size 4194304 --run-timeout-ms 300000 --out-dir "$raw_root/base-tcp-bulk"
bench compare "${base[@]}" --skip-sing-box --runs 5 --workload reality-vision-bulk-throughput \
  --connections 1 --iterations 256 --payload-size 4194304 --run-timeout-ms 120000 \
  --out-dir "$raw_root/base-reality-bulk"
bench compare "${base[@]}" --runs 5 --workload routed-tcp-freedom --geodata-dir "$geodata_dir" \
  --connections 8 --iterations 100 --payload-size 1024 --run-timeout-ms 120000 \
  --out-dir "$raw_root/base-geodata"
