# How long the app held data back after each advertised window, by the window's size. Per flow, uploads only.
import struct,sys,collections
data=open(sys.argv[1],'rb').read(); off=24; flows=collections.defaultdict(list); first=None
while off+16<=len(data):
    s,u,k,l=struct.unpack_from('<IIII',data,off); p=data[off+16:off+16+k]; off+=16+k
    if not p or p[0]>>4!=4 or p[9]!=6: continue
    h=(p[0]&15)*4; sp,dp,seq,ack=struct.unpack_from('!HHII',p,h); dof=(p[h+12]>>4)*4; win=struct.unpack_from('!H',p,h+14)[0]
    t=s+u/1e6; first=first or t; out=p[12:16]==bytes([198,51,100,7]); app=p[16:20]==bytes([198,51,100,7])
    if out or app: flows[dp if out else sp].append((t-first,out,seq,ack,win,l-h-dof))
small=collections.Counter(); waits=[]; resend=0; acks=data_packets=0
for key,ps in flows.items():
    edge=None; top=None; since=None
    if sum(p[5] for p in ps if not p[1])<400000: continue
    for t,out,seq,ack,win,l in ps:
        if out:
            acks+=1; small['0' if win==0 else '<1460' if win<1460 else '<2920' if win<2920 else '<16384' if win<16384 else 'more']+=1
            room=((ack+win)-(top or ack))&0xffffffff
            if room<0x7fffffff and room>=1460 and top is not None and since is None: since=(t,room)
        elif l:
            data_packets+=1
            if top is not None and ((seq-top)&0xffffffff)>0x7fffffff: resend+=1
            if since: waits.append((t-since[0],since[1],key,t))
            since=None; end=(seq+l)&0xffffffff; top=end if top is None or ((end-top)&0xffffffff)<0x7fffffff else top
waits.sort(reverse=True); print(sys.argv[1].split('/')[-1],'data',data_packets,'resent',resend,'acks',acks,dict(small)); print('  longest waits with room for a segment (s, room, flow, at):',[(round(a,2),b,c,round(d,2)) for a,b,c,d in waits[:6]])
