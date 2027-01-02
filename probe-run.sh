set -e
sudo apt-get update -q >/dev/null; sudo apt-get install -qy --no-install-recommends texlive-latex-base texlive-fonts-recommended texlive-latex-recommended lmodern cm-super-minimal >/dev/null 2>&1 || true
python3 -m venv /tmp/v; /tmp/v/bin/pip -q install fonttools
cat > /tmp/g.py <<'P'
from fontTools import agl
import glob,re,collections
ok=lambda c: c<0x590 or 0x1e00<=c<0x2700 or 0xfb00<=c<=0xfb06 or 0x27e0<=c<0x2b00 or 0x1d400<=c<0x1d800
G={}
for n,u in agl.AGL2UV.items():
    u=u if isinstance(u,(tuple,list)) else (u,)
    if all(ok(c) for c in u): G[n]=u
T={}
for f in glob.glob('/usr/share/**/glyphtounicode*.tex',recursive=True):
    for n,u in re.findall(r'\\pdfglyphtounicode\{([^}]+)\}\{([0-9A-F ]+)\}',open(f,errors='replace').read()): T.setdefault(n,tuple(int(x,16) for x in u.split()) if ' ' in u or len(u)<=5 else None)
names=collections.Counter()
for f in glob.glob('/usr/share/**/*.pfb',recursive=True):
    if not re.search(r'/(amsfonts|lm|cm-super|txfonts|pxfonts)/|/cm',f): continue
    b=open(f,'rb').read(); i=b.find(b'/Encoding'); j=b.find(b'eexec')
    for n in re.findall(rb'dup\s+\d+\s*/(\S+)\s+put',b[i:j]): names[n.decode()]+=1
M={n:T[n] for n in names if n not in G and T.get(n)}
missing=[n for n in names if n not in G and not T.get(n)]
print('COUNT',len(G),len(M),len(missing))
def out(tag,d):
    it=[f"{n}:{'_'.join('%X'%c for c in u)}" for n,u in sorted(d.items(),key=lambda x:(x[1],x[0]))]
    for i in range(0,len(it),40): print(tag,' '.join(it[i:i+40]))
out('AGL',G); out('TEX',M)
for i in range(0,len(missing),40): print('MISS',' '.join(missing[i:i+40]))
P
/tmp/v/bin/python /tmp/g.py
