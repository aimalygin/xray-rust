import struct,sys,collections
data=open(sys.argv[1],'rb').read(); off=24; flows=collections.defaultdict(list); n=0; first=None
while off+16<=len(data):
    s,u,k,l=struct.unpack_from('<IIII',data,off); p=data[off+16:off+16+k]; off+=16+k; n+=1
    if not p or p[0]>>4!=4 or p[9]!=6: continue
    h=(p[0]&15)*4; src,dst=p[12:16],p[16:20]; sp,dp,seq,ack=struct.unpack_from('!HHII',p,h); dof=(p[h+12]>>4)*4; fl=p[h+13]; win=struct.unpack_from('!H',p,h+14)[0]
    t=s+u/1e6; first=first or t; out=src==bytes([198,51,100,7]); app=dst==bytes([198,51,100,7])
    if not(out or app): continue
    flows[(dp,sp) if out else (sp,dp)].append((t-first,'core' if out else 'app ',seq,ack,win,l-h-dof,fl))
print(n,'packets',len(flows),'flows to the echo host')
for key,ps in sorted(flows.items(),key=lambda x:x[1][0][0]):
    app=[p for p in ps if p[1]=='app ' and (p[5]>0)]
    sent=sum(p[5] for p in app)
    if sent<400000: continue
    isn_a=ps[0][2]; isn_c=next((p[2] for p in ps if p[1]=='core'),0)
    gaps=[(a,b) for a,b in zip(app,app[1:]) if b[0]-a[0]>1]
    zero=sum(1 for p in ps if p[1]=='core' and p[4]<1460)
    if not gaps: continue
    print(f'flow {key[0]} start {ps[0][0]:.2f} end {ps[-1][0]:.2f} app bytes {sent}, windows below one segment {zero}')
    for a,b in gaps[:4]:
        i=ps.index(a); j=ps.index(b)
        print(f'  pause {b[0]-a[0]:.2f} s')
        for q in ps[max(0,i-3):i+8]+[None]+ps[max(i+8,j-2):j+5]:
            if q is None: print('     ...'); continue
            t,w,seq,ack,win,l,fl=q
            print(f"     {t:9.4f} {w} seq {(seq-(isn_a if w=='app ' else isn_c))&0xffffffff:7} ack {(ack-(isn_c if w=='app ' else isn_a))&0xffffffff:7} win {win:6} len {l:5} flags {fl:02x}")
