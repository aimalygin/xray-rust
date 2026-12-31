import json,glob,sys,statistics as st
P=sys.argv[1]
for f in sorted(glob.glob(P+'/results/diag-*.jsonl')):
    up=[r for r in map(json.loads,open(f)) if r['request']=='up 524288']
    if not up: continue
    t0=min(r['start'] for r in up); done=lambda r:r['start']-t0+r['lastByte']; m=st.median(map(done,up)); late=[r for r in up if done(r)>m+1]
    print(f"{f.split('/')[-1]:26} {len(up)} flows, median last byte {m:.1f} s, latest {max(map(done,up)):.1f} s, late flows {len(late)}")
    for r in late:
        s=[(t+r['start']-t0,n) for t,n in r.get('series') or []]
        if not s: continue
        tot=0; before=sum(n for t,n in s if t<=m)
        print('    flow',r['flow'],'had',before,'of 524288 at the median; then (time, total bytes, reads) per 0.25 s:')
        b={}
        for t,n in s:
            tot+=n
            if t>m-0.5: k=int(t/0.25); x=b.setdefault(k,[0,0]); x[0]=tot; x[1]+=1
        print('     ',[(round(k*.25,2),*v) for k,v in b.items()][:60])
        print('      raw tail',[(round(t,3),n) for t,n in s if t>m+0.3][:24])
