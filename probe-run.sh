set +e
# every office: case of this change, one after another
cat > /tmp/m.py <<'P'
import re,subprocess,sys
s=open('scripts/gates-have-teeth.sh').read()
bad=0
for name,cmd,edit,want in re.findall(r'run_case "(office: [^"]+)" fail \\\n\t"([^"]+)" \\\n\t"\$\(py \'(.*?)\'\)" \\\n\t"([^"]+)"',s,re.S):
    subprocess.run(['git','checkout','-q','crates'])
    # as bash reads it within single quotes, and then printf %s
    def e(p,a,b):
        t=open(p).read(); assert t.count(a)==1,(name,t.count(a)); open(p,'w').write(t.replace(a,b))
    exec(edit,{'edit':e})
    r=subprocess.run(cmd,shell=True,capture_output=True,text=True); out=r.stdout+r.stderr
    ok=want in out; bad+=not ok
    print('killed' if ok else 'error: NOT KILLED',name); 
    if not ok: print(out[-1500:])
subprocess.run(['git','checkout','-q','crates']); print('error: %d not killed'%bad if bad else 'test result: all killed')
sys.exit(bad>0)
P
python3 /tmp/m.py
