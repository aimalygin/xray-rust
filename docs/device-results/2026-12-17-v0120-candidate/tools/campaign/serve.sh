#!/usr/bin/env bash
# Run from the private test directory. Only the two existing test services use this port.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
case "$1" in
  android-xicmp) args=(run-v08-android-protocol-fixture.py --suite v010 --protocol xicmp --vless-encryption) ;;
  ios-xicmp) args=(run-v07-apple-protocol-fixture.py --protocol xicmp --mode smoke --vless-encryption) ;;
  ios-wan-reality) args=(run-v08-apple-acceptance-fixture.py --suite reality-v011 --mode transitions) ;;
  ios-wan-hysteria2) args=(run-v07-apple-protocol-fixture.py --protocol hysteria2 --mode transitions) ;;
  ios-wan-wireguard-idle) args=(run-v07-apple-protocol-fixture.py --protocol wireguard-idle --mode transitions) ;;
  ios-wan-xhttp-h3) args=(run-v08-apple-acceptance-fixture.py --suite xhttp-h3-v010 --mode transitions) ;;
  *) exit 64 ;;
esac
[[ $2 =~ ^[1-3]$ ]] || exit 64
run=$1-a$2
test ! -e "$run"
test ! -e "$run.stop"
sha256sum --check --strict SHA256SUMS >/dev/null
ip=$(ip -4 -o addr show dev ens6 scope global | awk 'NR==1{print $4}' | cut -d/ -f1)
[[ $ip =~ ^[0-9.]+$ ]] || exit 1
units=(xray-apple-device-probe-server.service xray-xhttp-device-test.service)
exec 9>.fixture.lock
flock -n 9
for unit in "${units[@]}"; do systemctl is-active --quiet "$unit" || exit 1; done
for proto in t u; do ss -ln"$proto" 'sport = :53053' | grep -q ':53053 ' || exit 1; done
child=
restore() {
  trap - EXIT
  trap '' HUP TERM INT
  if [[ -n $child ]]; then kill -TERM "$child" 2>/dev/null || true; wait "$child" || true; fi
  systemctl start "${units[@]}" || exit 2
  sleep 2
  for unit in "${units[@]}"; do systemctl is-active --quiet "$unit" || exit 2; done
  for proto in t u; do ss -ln"$proto" 'sport = :53053' | grep -q ':53053 ' || exit 2; done
  echo "restored both test services on TCP/UDP 53053"
}
trap restore EXIT
trap 'exit 130' HUP TERM INT
systemctl stop "${units[@]}"
if ss -lnut 'sport = :53053' | grep -q ':53053 '; then exit 1; fi
echo "reserved test port 53053"
python3 "scripts/${args[0]}" "${args[@]:1}" --bind "$ip" --port 53053 --reference-binary "$PWD/xray-linux-amd64" --reference-sha256 5d90c131cfd3a18abc13016cc40d647233aa68e75c0084b2b1558cb98f3b138f --output "$PWD/$run" --seconds 1800 9>&- &
child=$!
while kill -0 "$child" 2>/dev/null; do
  if test -f "$run.stop"; then break; fi
  sleep 2
done
