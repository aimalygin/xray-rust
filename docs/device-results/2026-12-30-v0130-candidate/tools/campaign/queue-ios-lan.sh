#!/bin/bash
# iPhone LAN runs of candidate 0.13.0 (docs/v011-release-evidence.md "Apple", runs 1, 3, 4 and the LAN part of 5,
# then the shared scenarios as in 0.10.1). Each run goes through attempt.sh. The queue stops at the first unexpected
# outcome so a failure is looked at before anything else runs. With an argument it runs that one run only.
O=<stand>; T=$O/tools
export IPHONE_UDID=<iphone-udid> DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
last() { ls -d "$O/results/ios/$1"/attempt-* 2>/dev/null | sort -V | tail -1; }
r() { local run=$1 want=$2; shift 2; echo "### $(date -u +%T) $run"; "$@" 2>&1 | tail -2
      local a; a=$(last "$run"); local got; got=$(cat "$a/outcome.txt" 2>/dev/null || echo none)
      echo "### $(date -u +%T) $run ${a##*/}: $got"
      [ "$got" = "$want" ] || { echo "### STOP: $run ${a##*/} is '$got', expected '$want'"; exit 1; }; }
only="${1:-all}"
want() { [ "$only" = all ] || [ "$only" = "$1" ]; }
A="$T/attempt.sh ios"; R=$T/run_apple_v011.sh; F=run-v07-apple-protocol-fixture.py; AF=run-v08-apple-acceptance-fixture.py
# Full set, LAN: Hysteria2 and WireGuard (keepAlive), then VLESS+REALITY alone (its decoy needs www.google.com:443).
want ios-full-smoke && r ios-full-smoke "done:passed" $A ios-full-smoke $R $F --protocol both --mode smoke
want ios-full-lifecycle && r ios-full-lifecycle "done:passed" $A ios-full-lifecycle $R $F --protocol both --mode lifecycle
want ios-full-resources && r ios-full-resources "done:passed" $A ios-full-resources $R $F --protocol both --mode resources
want ios-reality-smoke && r ios-reality-smoke "done:passed" env WARMUP_SECONDS=10 $A ios-reality-smoke $R $AF --suite reality-v011 --mode smoke
want ios-reality-lifecycle && r ios-reality-lifecycle "done:passed" env WARMUP_SECONDS=10 $A ios-reality-lifecycle $R $AF --suite reality-v011 --mode lifecycle
want ios-reality-resources && r ios-reality-resources "done:passed" env WARMUP_SECONDS=10 $A ios-reality-resources $R $AF --suite reality-v011 --mode resources
# Sniffing and import.
want ios-sniff && r ios-sniff "done:passed" $A ios-sniff $R $F --protocol sniff-v011 --mode smoke
want ios-import && r ios-import "done:passed" $A ios-import $R $F --protocol import-v011 --mode smoke
# Legacy: the 0.10 LAN runs (mKCP and MASQUE in smoke, the 0.10 smoke set, the twelve 0.9 protocols).
want ios-v010-smoke && r ios-v010-smoke "done:passed" $A ios-v010-smoke $R $F --protocol v010 --mode smoke
want ios-smoke-v010 && r ios-smoke-v010 "done:passed" $A ios-smoke-v010 $R $F --protocol smoke-v010 --mode smoke --previous-reference-binary <release-dir>/references/xray-v26.11.9
want ios-legacy-v010 && r ios-legacy-v010 "done:passed" env WARMUP_SECONDS=10 $A ios-legacy-v010 $R $AF --suite legacy-v010 --mode smoke
# Shared scenarios, as in 0.10.1.
want ios-shared && r ios-shared "done:passed" $A ios-shared $R $T/shared/shared_fixture_v09.py --platform apple
# The negative control must fail: literal-IP TCP passes, the synthetic name does not.
want ios-fakedns-negative && r ios-fakedns-negative "done:failed" $A ios-fakedns-negative $R $T/shared/shared_fixture_v09.py --platform apple --ip-strategy AsIs --only ip-on-demand
want ios-fakedns-recovery && r ios-fakedns-recovery "done:passed" $A ios-fakedns-recovery $R $T/shared/shared_fixture_v09.py --platform apple --only ip-on-demand
echo "### $(date -u +%T) queue done"
