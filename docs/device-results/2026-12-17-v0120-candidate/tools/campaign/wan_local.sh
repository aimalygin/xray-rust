#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${PHONE:?}" "${CANDIDATE:?}" "${REV:?}" "${ANDROID_SERIAL:?}" "${IPHONE_UDID:?}"
[[ "$REV" =~ ^[a-f0-9]{40}$ ]] || exit 1
test "$(git -C "$CANDIDATE" rev-parse HEAD)" = "$REV"
test "$(git -C "$CANDIDATE" remote get-url --push origin)" = "https://github.com/aimalygin/xray-rust.git"
test -z "$(git -C "$CANDIDATE" status --porcelain)"
name=$1
case "$name" in
 android-xicmp) platform=android; runner="$PHONE/tools/run_android_v011.sh";;
 ios-xicmp|ios-wan-reality|ios-wan-hysteria2|ios-wan-wireguard-idle|ios-wan-xhttp-h3)
    platform=ios; runner="$PHONE/tools/run_apple_v011.sh";;
 *) exit 64;;
esac
base=$PHONE/results/$platform/$name
n=1
while [ -e "$base/attempt-$n" ]; do n=$((n+1)); done
test "$n" -le 3
dir=$base/attempt-$n
mkdir -p "$base"
mkdir "$dir"
remote=$(cat "$PHONE/wan-dir")
[[ "$remote" =~ ^/tmp/xray-0120-[[:alnum:]]{10}$ ]] || exit 1
run=$name-a$n
opts=(-o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3)
host=xray-vps
echo "starting $name attempt $n"
finish() {
  rc=$?
  trap - EXIT
  trap '' HUP TERM INT
  if [ -f "$dir/probe.json" ]; then unlink "$dir/probe.json"; fi
  ssh "${opts[@]}" "$host" "cd $remote && touch $run.stop" || ssh "${opts[@]}" "$host" "cd $remote && touch $run.stop" || echo 'Stop signal failed'
  wait "$worker" || rc=1
  grep -q 'restored both test services' "$dir/fixture.log" || rc=2
  ssh "${opts[@]}" "$host" "test ! -e $remote/$run/v07-probe.json && test ! -e $remote/$run/server.json && systemctl is-active xray-apple-device-probe-server.service && systemctl is-active xray-xhttp-device-test.service" || rc=2
  if [ "$rc" = 2 ]; then echo 'CHECK TEST SERVICES'; exit 2; fi
  echo "restored 53053"
  scp -q "${opts[@]}" "$host:$remote/$run/server.log" "$dir/server.log" || echo 'no server.log'
  if [ "$name" = ios-wan-wireguard-idle ]; then
     scp -q "${opts[@]}" "$host:$remote/$run/wireguard-sources.jsonl" "$dir/wireguard-sources.jsonl" || exit 1
  fi
  exit "$rc"
}
echo "$REV $name $n 53053 $(date -u +%FT%TZ)" > "$dir/fixture-command.txt"
ssh "${opts[@]}" "$host" "cd $remote && exec bash serve.sh $name $n" > "$dir/fixture.log" 2>&1 < /dev/null &
worker=$!
trap finish EXIT
trap 'exit 130' INT HUP TERM
for i in {1..45}; do
  kill -0 "$worker" || exit 1
  grep -q 'Fixture ready:' "$dir/fixture.log" && break
  sleep 2
done
grep -q 'Fixture ready:' "$dir/fixture.log"
scp -q "${opts[@]}" "$host:$remote/$run/v07-probe.json" "$dir/probe.json"
chmod 600 "$dir/probe.json"
ATTEMPT=$n PROBE_FILE="$dir/probe.json" RUN_SECONDS=1650 "$PHONE/tools/attempt.sh" "$platform" "$name" "$runner"
