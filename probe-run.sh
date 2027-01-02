set -e
sudo apt-get update -q >/dev/null; sudo apt-get install -qy --no-install-recommends libreoffice-writer pandoc >/dev/null 2>&1 || true
python3 -m venv /tmp/v; /tmp/v/bin/pip -q install python-docx docx2txt mammoth
mkdir -p /tmp/c/poi /tmp/c/lo /tmp/c/own
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/apache/poi /tmp/poi; (cd /tmp/poi; git sparse-checkout set test-data/document test-data/openxml4j)
git clone -q --depth 1 https://github.com/python-openxml/python-docx /tmp/pd
git clone -q --depth 1 https://github.com/mwilliamson/python-mammoth /tmp/mm
for d in /tmp/poi /tmp/pd /tmp/mm; do find $d -name '*.docx' -o -name '*.dotx' | while read f; do cp "$f" "/tmp/c/poi/$(basename $d)-$(basename "$f")"; done; done
cargo build -q --release -p tokenfuse-filetext --example read
cat > /tmp/made.py <<'P'
import docx,sys
from docx.shared import Pt
d=docx.Document(); d.add_heading('Звіт про рахунок',0); p=d.add_paragraph('The card is 4111'); p.add_run('1111').bold=True; p.add_run('11111111')
t=d.add_table(rows=2,cols=3); [setattr(c,'text',f'cell {i}') for i,c in enumerate(t._cells)]
d.sections[0].header.paragraphs[0].text='A header'; d.save('/tmp/c/own/python-docx.docx')
P
/tmp/v/bin/python /tmp/made.py
printf '# A title\n\nA paragraph with a note[^1] and *some* **words**.\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n[^1]: the note\n' > /tmp/a.md; pandoc /tmp/a.md -o /tmp/c/own/pandoc.docx
cp /tmp/c/own/*.docx /tmp/lo-in- 2>/dev/null || true
mkdir -p /tmp/in; cp /tmp/c/own/*.docx /tmp/in/; (cd /tmp/in; soffice --headless --convert-to 'docx:MS Word 2007 XML' --outdir /tmp/c/lo *.docx >/dev/null 2>&1; soffice --headless --convert-to 'docx:Office Open XML Text' --outdir /tmp/c/own/ooxml *.docx >/dev/null 2>&1) || true
for f in /tmp/c/own/ooxml/*; do cp $f /tmp/c/lo/strict-$(basename $f); done 2>/dev/null || true
find /tmp/c -type f -print0 | sort -z | xargs -0 target/release/examples/read > /tmp/out.jsonl
cat > /tmp/cmp.py <<'P'
import json,collections,re,docx2txt,mammoth,sys,zipfile
why=collections.Counter(); lost=[]; rows=[json.loads(l) for l in open('/tmp/out.jsonl')]
slow=sorted(rows,key=lambda r:-r['took_us'])[:5]
for r in rows:
    why[r['came']]+=1
    n=r['name'].split('/')[-1]
    if not r['came'].startswith('read'):
        print('UNREAD',r['came'],n,r['size'])
        try:
            z=zipfile.ZipFile(r['name']); t=z.read('[Content_Types].xml').decode('utf8','replace')
            if r['came']=='Part': print('   ',[k for k in sorted(set(re.findall(r'ContentType="([^"]+)"',t))-set(['application/xml'])) if not k.endswith('+xml')], [(i.filename,z.read(i)[:72]) for i in z.infolist() if i.filename.endswith(('.bin','.odttf','style-map'))][:3])
            if r['came'] in('Archive',): print('   ',[(hex(i.flag_bits),i.compress_type,len(i.extra),i.filename) for i in z.infolist()][:6], z.comment[:20])
        except Exception as e: print('    ',type(e).__name__,str(e)[:80])
        continue
    ours=re.sub(r'\s+','','\n'.join(r['texts']))
    for who,get in (('docx2txt',lambda f:docx2txt.process(f)),('mammoth',lambda f:mammoth.extract_raw_text(open(f,'rb')).value)):
        try: theirs=get(r['name'])
        except Exception as e: print('THEY FAIL',who,n,type(e).__name__); continue
        for line in theirs.split('\n'):
            words=[w for w in re.split(r'\s+',line) if w]
            miss=[w for w in words if w not in ours]
            if miss: lost.append((who,n,miss[:3],line[:80]))

for r in rows:
    if r['came'].endswith('Only'):
        t=docx2txt.process(r['name']); print('ONLY',r['name'].split('/')[-1],repr(re.sub(r'\s+',' ',t))[:80])
print(collections.Counter((r['name'].split('/')[3],r['came'][:10]) for r in rows))
for r in rows:
    if r['came']=='TooLarge': z=zipfile.ZipFile(r['name']); print(r['name'],[(i.filename,i.file_size,z.read(i).count(b'<')) for i in z.infolist() if i.file_size>300000])
print(why,len(rows)); print('LOST',len(lost)); [print('  ',x) for x in lost[:60]]
print('SLOW',[(s['name'].split('/')[-1],s['took_us'],s['size']) for s in slow])
P
/tmp/v/bin/python /tmp/cmp.py
