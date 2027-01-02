# fills /tmp/c/<where>/ with files of other programs
mkdir -p /tmp/c/poi /tmp/c/lo /tmp/c/pp /tmp/c/xp
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/apache/poi /tmp/poi; (cd /tmp/poi; git sparse-checkout set test-data)
git clone -q --depth 1 https://github.com/scanny/python-pptx /tmp/pp
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/LibreOffice/core /tmp/lo; (cd /tmp/lo; git sparse-checkout set sc/qa/unit/data/xlsx sd/qa/unit/data/pptx chart2/qa/extras/data/xlsx chart2/qa/extras/data/pptx oox/qa/unit/data)
git clone -q --depth 1 https://github.com/jmcnamara/XlsxWriter /tmp/xw
for w in poi pp lo xw; do find /tmp/$w -name '*.xlsx' -o -name '*.pptx' -o -name '*.xltx' -o -name '*.potx' -o -name '*.ppsx' -o -name '*.docx' -o -name '*.dotx' | grep -v '/~' | while read f; do mkdir -p /tmp/c/$w; cp "$f" "/tmp/c/$w/$(echo "${f#/tmp/$w/}" | tr / +)"; done; done
python3 - <<'P'
import zipfile,glob,re,collections
import xml.etree.ElementTree as T
c=collections.defaultdict(collections.Counter); ex={}; files=collections.Counter(); google=[]; apps=collections.Counter()
for f in sorted(glob.glob('/tmp/c/*/*')):
    if f.endswith('x') is False: continue
    files[f.split('/')[3]+' '+f[-4:]]+=1
    try:
        z=zipfile.ZipFile(f); t=T.fromstring(z.read('[Content_Types].xml'))
    except Exception as e: continue
    d={}; o={}
    for e in t:
        (d if 'Extension' in e.attrib else o)[(e.get('Extension') or e.get('PartName')).lower()]=e.get('ContentType')
    try:
        a=z.read('docProps/app.xml').decode('utf8','replace'); m=re.search('<(?:\w+:)?Application>([^<]*)',a); apps[(m and m.group(1)[:30], f[-4:])]+=1
    except Exception: apps[('none',f[-4:])]+=1
    for i in z.infolist():
        k=o.get('/'+i.filename.lower()) or d.get(i.filename.rsplit('.',1)[-1].lower()) or 'NONE'
        if k=='NONE' and (i.filename=='[Content_Types].xml' or i.filename.endswith('/')): continue
        if k.endswith('+xml') or k in('application/xml','text/xml'): 
            continue
        try: b=z.read(i)[:72]
        except Exception as e: b=repr(e).encode()
        c[k][f[-4:]]+=1; ex.setdefault(k,[]).append((f.split('/')[-1][-50:],i.filename[-40:],i.file_size,b))
    if b'google' in z.read('[Content_Types].xml') or any('metadata' == n.rsplit('/',1)[-1] for n in z.namelist()): google.append((f,[n for n in z.namelist() if 'metadata' in n]))
print(files); print(apps.most_common(40))
for k,v in sorted(c.items(),key=lambda x:-sum(x[1].values())): 
    print(k,dict(v)); 
    for e in ex[k][:3]+ex[k][-2:]: print('     ',e)
print('GOOGLE',google[:20])
P
