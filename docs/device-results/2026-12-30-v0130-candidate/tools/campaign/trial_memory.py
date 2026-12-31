import json,glob,sys,statistics as st
P=sys.argv[1]
old={ (s['session'].split('/')[0]):s for s in json.load(open('docs/device-results/2026-12-17-v0120-candidate/trials/measurements.json'))['sessions'] if s['platform']=='ios'}
for f in sorted(glob.glob(P+'/results/ios/*trial-*/attempt-*/result.json')):
    n=f.split('/ios/')[1].split('/')[0]; rows=json.load(open(f)); o={r['stage']:r for r in old.get(n,{}).get('rows',[])}
    print('==',f.split('/ios/')[1][:-12],rows[-1].get('result'))
    for r in rows:
        if r['event']!='tun-result': continue
        s=[x for x in rows if x['event']=='tun-sample' and x['stage']==r['stage']]; fails=sum(x['event']=='tun-ping-failed' and x.get('stage')==r['stage'] for x in rows)
        q=o.get(r['stage']); qs=(q or {}).get('series') or []
        print(f"  {r['stage']:20} {r['bytes']/2**20/r['seconds']:6.1f} MiB/s, sampled max {max([x['footprint'] for x in s]+[r['footprint']])/2**20:5.1f} MiB, lifetime peak {r['after'].get('peakFootprint',0)/2**20:5.1f}, latency max {max([x['latency'] for x in s] or [0])*1000:5.0f} ms, dropped {r['dropped']}, ping fails {fails}" + (f" | 0.12: {q['mibPerSecond']:.1f} MiB/s, sampled max {max([x['footprint'] for x in qs]+[q['endFootprintBytes']])/2**20:.1f}, session peak {old[n]['lifetimePeakFootprintBytes']/2**20:.1f}" if q else ''))
