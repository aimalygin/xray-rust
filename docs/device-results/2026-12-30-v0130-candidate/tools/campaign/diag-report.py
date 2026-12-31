import json,glob,sys
P=sys.argv[1]
for f in sorted(glob.glob(P+'/results/ios/*-tls-*/attempt-1/result.json')):
    n=f.split('/')[-3]
    if n.startswith(('repro','diag','old')): print(n,[(r['stage'][7:],round(r['seconds'],1)) for r in json.load(open(f)) if r['event']=='tun-result'])
for f in sorted(glob.glob(P+'/results/diag-*.jsonl')):
    rows=[json.loads(l) for l in open(f)]; up=[r for r in rows if r['request']=='up 524288']
    if not up: continue
    t0=min(r['start'] for r in up)
    print(f.split('/')[-1],len(up),'flows; last starts',sorted(round(r['start']-t0,1) for r in up)[-3:],'last bytes at',sorted(round(r['start']-t0+r['lastByte'],1) for r in up)[-6:],'last ends',sorted(round(r['start']-t0+r['end'],1) for r in up)[-4:])
    for r in up:
        if r['gaps']: print('   flow',r['flow'],'start',round(r['start']-t0,2),'gaps (at byte, s)',r['gaps'],'end',r['end'],r['outcome'])
