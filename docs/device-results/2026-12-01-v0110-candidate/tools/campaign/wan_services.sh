#!/bin/bash
# usage: wan_services.sh stop|start
# Port 53053 on the VPS is the one test port (owner's rule). Its two test services hold it: UDP
# xray-apple-device-probe-server.service and TCP xray-xhttp-device-test.service. stop records their
# state and PIDs in results/wan-services-<stamp>-before.txt and stops both for the WAN runs; start
# restarts both and records that 53053 is held again. x-ui is never touched.
set -u
O=<stand>
U="xray-apple-device-probe-server.service xray-xhttp-device-test.service"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
case "${1:?stop|start}" in
  stop) ssh xray-vps "for u in $U; do echo \$u \$(systemctl is-active \$u) pid=\$(systemctl show -p MainPID --value \$u); done; ss -lntup | grep ':53053 '" > "$O/results/wan-services-$stamp-before.txt" 2>&1
        ssh xray-vps "systemctl stop $U; ss -lntup | grep ':53053 ' || echo '53053 free'" | tee -a "$O/results/wan-services-$stamp-before.txt" ;;
  start) ssh xray-vps "systemctl start $U; sleep 2; for u in $U; do echo \$u \$(systemctl is-active \$u); done; ss -lntup | grep ':53053 '; systemctl is-active x-ui" | tee "$O/results/wan-services-$stamp-after.txt" ;;
  *) echo "stop|start"; exit 2 ;;
esac
