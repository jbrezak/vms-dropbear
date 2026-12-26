import re,sys
M32=0xffffffff
class CPU:
    def __init__(s,src):
        s.R=[0]*16; s.mem={}; s.N=s.Z=s.C=s.V=0
        s.prog=[]; s.labels={}
        for ln in open(src):
            ln=ln.split(';')[0].rstrip()
            if not ln.strip(): continue
            m=re.match(r'^(\w+\$?):\s*(.*)$',ln) 
            m2=re.match(r'^(\d+\$):\s*(.*)$',ln)
            lab=None
            if m2: lab,ln=m2.group(1),m2.group(2)
            ln=ln.strip()
            if lab: s.labels[lab]=len(s.prog)
            if not ln or ln.startswith('.'): continue
            op,_,args=ln.partition(' ')
            s.prog.append((op.upper(),[{'SP':'R14','AP':'R12'}.get(a.strip(),a.strip()) for a in re.split(r',(?![^(]*\))',args)] if args.strip() else []))
    def rb(s,a): return s.mem.get(a&M32,0)
    def rl(s,a): return sum(s.rb(a+i)<<(8*i) for i in range(4))
    def wl(s,a,v):
        for i in range(4): s.mem[(a+i)&M32]=(v>>(8*i))&255
    def ea(s,t):
        t=t.strip()
        m=re.match(r'^(-?\d*)\((R\d+|SP|AP)\)(\+?)$',t)
        if m:
            d=int(m.group(1) or 0); r=m.group(2); r={'SP':14,'AP':12}.get(r) or int(r[1:])
            return (s.R[r]+d)&M32
        raise Exception('ea '+t)
    def isreg(s,t): return re.match(r'^R\d+$',t) is not None
    def imm(s,t):
        t=t.lstrip('#')
        if t.startswith('^X'): return int(t[2:],16)
        return int(t)
    def get(s,t):
        if t.startswith('#'): return s.imm(t)&M32
        if s.isreg(t): return s.R[int(t[1:])]
        return s.rl(s.ea(t))
    def put(s,t,v):
        v&=M32
        if s.isreg(t): s.R[int(t[1:])]=v
        else: s.wl(s.ea(t),v)
    def getq(s,t):
        if s.isreg(t): n=int(t[1:]); return s.R[n]|(s.R[n+1]<<32)
        a=s.ea(t); return s.rl(a)|(s.rl(a+4)<<32)
    def putq(s,t,v):
        v&=(1<<64)-1
        if s.isreg(t): n=int(t[1:]); s.R[n]=v&M32; s.R[n+1]=v>>32
        else: a=s.ea(t); s.wl(a,v&M32); s.wl(a+4,v>>32)
    def sx(s,v): return v-(1<<32) if v&0x80000000 else v
    def cc(s,v,c=0):
        s.Z=int(v&M32==0); s.N=int(bool(v&0x80000000)); s.C=c
    def run(s,args):
        # CALLS frame: AP -> arg block
        sp=0x10000000; ap=sp-4-4*len(args)
        s.wl(ap,len(args))
        for i,a in enumerate(args): s.wl(ap+4+4*i,a)
        s.R[12]=ap; s.R[14]=ap-0x100
        pc=0; steps=0
        while True:
            op,a=s.prog[pc]; pc+=1; steps+=1
            if op=='RET': return steps
            if op=='SUBL2': v=s.get(a[1])-s.get(a[0]); s.put(a[1],v); s.cc(v)
            elif op=='MOVL': v=s.get(a[0]); s.put(a[1],v); s.cc(v)
            elif op=='CLRL': s.put(a[0],0)
            elif op=='TSTB': s.cc(s.rb(s.ea(a[0])))
            elif op=='BNEQ': 
                if not s.Z: pc=s.labels[a[0]]
            elif op=='BEQL':
                if s.Z: pc=s.labels[a[0]]
            elif op=='BRW': pc=s.labels[a[0]]
            elif op=='CMPL':
                x,y=s.get(a[0]),s.get(a[1]); s.Z=int(x==y); s.N=int(s.sx(x)<s.sx(y)); s.C=int(x<y)
            elif op=='BGEQU':
                if not s.C: pc=s.labels[a[0]]
            elif op=='BLSSU':
                if s.C: pc=s.labels[a[0]]
            elif op=='BICL3': v=s.get(a[1])&~s.get(a[0])&M32; s.put(a[2],v); s.cc(v)
            elif op=='BICL2': v=s.get(a[1])&~s.get(a[0])&M32; s.put(a[1],v); s.cc(v)
            elif op=='BISL2': v=s.get(a[1])|s.get(a[0]); s.put(a[1],v); s.cc(v)
            elif op=='XORL2': v=s.get(a[1])^s.get(a[0]); s.put(a[1],v); s.cc(v)
            elif op=='EXTZV':
                pos,size=s.imm(a[0]),s.imm(a[1])
                if s.isreg(a[2]): base=s.R[int(a[2][1:])]; v=(base>>pos)&((1<<size)-1)
                else:
                    ad=s.ea(a[2]); bits=sum(s.rb(ad+i)<<(8*i) for i in range(8)); v=(bits>>pos)&((1<<size)-1)
                s.put(a[3],v); s.cc(v)
            elif op=='ADDL2':
                x,y=s.get(a[0]),s.get(a[1]); v=x+y; s.put(a[1],v); s.cc(v,int(v>M32))
            elif op=='ADDL3':
                x,y=s.get(a[0]),s.get(a[1]); v=x+y; s.put(a[2],v); s.cc(v,int(v>M32))
            elif op=='ADWC':
                x,y=s.get(a[0]),s.get(a[1]); v=x+y+s.C; s.put(a[1],v); s.cc(v,int(v>M32))
            elif op=='MULL2': s.put(a[1],s.get(a[1])*s.get(a[0]))
            elif op=='EMUL':
                p=s.sx(s.get(a[0]))*s.sx(s.get(a[1]))+s.sx(s.get(a[2])); s.putq(a[3],p)
            elif op=='ASHQ':
                n=s.imm(a[0]); q=s.getq(a[1]); q=q-(1<<64) if q>>63 else q
                s.putq(a[2],q>>(-n) if n<0 else q<<n)
            elif op=='ROTL':
                n=s.imm(a[0]); x=s.get(a[1]); s.put(a[2],((x<<n)|(x>>(32-n)))&M32)
            elif op=='DECL': v=s.get(a[0])-1; s.put(a[0],v); s.cc(v)
            else: raise Exception('op '+op)
