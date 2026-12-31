#!/bin/bash
# queue-after.sh <P>: waits for WAIT_PID, then held downloads on three builds, then DNS bursts on the tunnel's own DNS path.
P=$1; T=$P/tools; export IPHONE_UDID=<iphone-udid>
bash $T/queue-hold.sh $P hold-1 hold012-1 hold-2 > $P/results/queue-hold.log 2>&1
for n in 50 60; do PAGE_DNS=managed PAGE_RUN=page-managed-$n NAMES=$n PAUSE=1 VIDEOS=1 PLAY=3 bash $T/run-page.sh 1 | grep -E '"report"|no report|did not' | cut -c1-900; done > $P/results/queue-page-managed.log 2>&1
