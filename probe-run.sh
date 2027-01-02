set -e
sudo apt-get update -q >/dev/null
sudo apt-get install -qy --no-install-recommends poppler-utils qpdf ghostscript libreoffice-writer pandoc texlive-latex-base texlive-latex-recommended texlive-fonts-recommended texlive-xetex texlive-luatex lmodern librsvg2-bin fonts-dejavu fonts-liberation wkhtmltopdf python3-cairo fonts-noto-cjk fonts-noto-color-emoji python3-venv >/dev/null 2>&1 || echo APT FAILED
python3 -m venv --system-site-packages /tmp/v; /tmp/v/bin/pip -q install pdfminer.six reportlab fpdf2 weasyprint matplotlib typst python-docx pypdf || echo PIP FAILED
mkdir -p /tmp/c/made /tmp/c/pdfbox /tmp/c/pdfjs /tmp/w
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/apache/pdfbox /tmp/pb; (cd /tmp/pb; git sparse-checkout set pdfbox/src/test/resources examples/src/test/resources tools/src/test/resources)
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/mozilla/pdf.js /tmp/pj; (cd /tmp/pj; git sparse-checkout set test/pdfs)
n=0; find /tmp/pb -name '*.pdf' | sort | while read f; do cp "$f" "/tmp/c/pdfbox/$(basename "$f")"; done
cp /tmp/pj/test/pdfs/*.pdf /tmp/c/pdfjs/
cp -r crates/filetext/src /tmp/src
cat > /tmp/ins.py <<'P'
import re,glob
for f in glob.glob('crates/filetext/src/pdf/*.rs'):
    t=open(f).read(); n=f.split('/')[-1]; out=[]
    for i,l in enumerate(t.split('\n'),1):
        if 'let letter = font.letter(code).ok_or(Why::Font)?' in l: l=l.replace('.ok_or(Why::Font)?','.ok_or_else(|| { eprintln!("AT code {code} {}", font.says_dbg); Why::Font })?')
        g=f'{n}:{i}'
        l=re.sub(r'ok_or\((Why::\w+|self\.why)\)',lambda m:f'ok_or_else(|| crate::at("{g}",{m[1]}))',l)
        l=re.sub(r'map_err\(\|_\| (Why::\w+|self\.why)\)',lambda m:f'map_err(|_| crate::at("{g}",{m[1]}))',l)
        l=re.sub(r'Err\((Why::\w+|self\.why)\)(?! =>)',lambda m:f'Err(crate::at("{g}",{m[1]}))',l)
        if re.search(r'\bmust\(',l) and 'fn must' not in l and 'words.must' not in l and 'self.must' not in l: l=l.replace('must(',f'crate::ln("{g}"); must(',1) if l.strip().startswith('must(') else l
        if n=='object.rs' and 'self.why' in l: l=l.replace(f'crate::at("{g}",self.why)',f'crate::atw("{g}",self.why,self.bytes,self.at)')
        out.append(l)
    t='\n'.join(out)
    if n=='file.rs': t=t.replace('        Err(crate::at("file.rs:','        Err(crate::at_must("file.rs:',1)
    if n=='font.rs':
        t=t.replace('pub(super) struct Font {','pub(super) struct Font { pub says_dbg: String,')
        t=re.sub(r'(\n\s*(?:let font = |Ok\()?)Font \{',r'\1Font { says_dbg: format!("{says:?}"),',t)
    open(f,'w').write(t)
p='crates/filetext/src/lib.rs'; t=open(p).read()
t+='''
thread_local!{static LN:std::cell::RefCell<&'static str> = const{std::cell::RefCell::new("")};}
#[allow(dead_code)] pub(crate) fn ln(g:&'static str){LN.with(|l|*l.borrow_mut()=g)}
#[allow(dead_code)] pub(crate) fn at(g:&str,w:Why)->Why{eprintln!("AT {g}");w}
#[allow(dead_code)] pub(crate) fn at_must(_:&str,w:Why)->Why{LN.with(|l|eprintln!("AT must {}",l.borrow()));w}
#[allow(dead_code)] pub(crate) fn atw(g:&str,w:Why,b:&[u8],at:usize)->Why{let a=at.saturating_sub(30);let e=at.saturating_add(30).min(b.len());eprintln!("AT {g} @{at} {:?}",String::from_utf8_lossy(b.get(a..e).unwrap_or_default()));w}
'''
open(p,'w').write(t)
p='crates/filetext/examples/read.rs'; t=open(p).read()
t=t.replace('        let (came, texts)','        eprintln!("FILE {name}");\n        let (came, texts)')
open(p,'w').write(t)
P
cp -r crates/filetext/examples /tmp/ex; python3 /tmp/ins.py; cargo build -q --release -p tokenfuse-filetext --example read 2>&1 | grep -A6 '^error' | head -40; cp target/release/examples/read /tmp/read-why || true
rm -rf crates/filetext/src crates/filetext/examples; cp -r /tmp/src crates/filetext/src; cp -r /tmp/ex crates/filetext/examples
cargo build -q --release -p tokenfuse-filetext --example read
cat > /tmp/made.py <<'P'
import sys,subprocess,os
O='/tmp/c/made/'; CARD='4111111111111111'
def t(f):
    try: f(); print('made',f.__name__)
    except Exception as e: print('NOT MADE',f.__name__,type(e).__name__,str(e)[:200])
def sh(*a): subprocess.run(a,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
html=f'''<html><head><meta charset=utf-8><style>table,td{{border:1px solid #333;border-radius:4px}} .b{{letter-spacing:3px}} .f{{font-family:"DejaVu Sans"}}</style></head><body><h1>Звіт about the account</h1><p>The card is {CARD} and an <b>office</b> file, <i>fi fl ffi</i>.</p><p>The card <b>4111</b>1111<i>1111</i>1111 again.</p><table><tr><td>41111111</td><td>11111111</td></tr></table><p class=b>{CARD}</p><p class=f>DejaVu {CARD} ї є ґ</p><ul><li>one</li><li>two</li></ul><a href="http://a.example/x">link</a><p>日本語 emoji 😀 → ✓</p></body></html>'''
open('/tmp/w/a.html','w').write(html)
plain=html.replace('日本語 emoji 😀 → ✓','plain').replace('Звіт','Report').replace('ї є ґ','')
open('/tmp/w/p.html','w').write(plain)
def chrome():
    for n in 'ap': sh('google-chrome','--headless=new','--no-sandbox','--disable-gpu',f'--print-to-pdf={O}chrome-{n}.pdf',f'/tmp/w/{n}.html')
def wk():
    sh('wkhtmltopdf','-q','/tmp/w/p.html',O+'wkhtmltopdf.pdf')
def weasy():
    import weasyprint
    weasyprint.HTML('/tmp/w/a.html').write_pdf(O+'weasy-a.pdf'); weasyprint.HTML('/tmp/w/p.html').write_pdf(O+'weasy-p.pdf')
def docx_():
    import docx
    d=docx.Document(); d.add_heading('Звіт про рахунок',0); p=d.add_paragraph('The card is 4111'); p.add_run('1111').bold=True; p.add_run('11111111')
    d.add_paragraph('a point',style='List Bullet'); d.add_paragraph('another',style='List Number')
    tb=d.add_table(rows=2,cols=3); [setattr(c,'text',f'cell {i}') for i,c in enumerate(tb._cells)]
    d.sections[0].header.paragraphs[0].text='A header'; d.save('/tmp/w/w.docx')
def lo():
    for n in ('w.docx','p.html'):
        sh('soffice','--headless','--convert-to','pdf','--outdir','/tmp/w/lo','/tmp/w/'+n)
    os.rename('/tmp/w/lo/w.pdf',O+'lo-docx.pdf'); os.rename('/tmp/w/lo/p.pdf',O+'lo-html.pdf')
    sh('soffice','--headless','--convert-to','pdf:writer_pdf_Export:{"SelectPdfVersion":{"type":"long","value":"2"},"ExportFormFields":{"type":"boolean","value":"true"}}','--outdir','/tmp/w/lo','/tmp/w/w.docx'); os.rename('/tmp/w/lo/w.pdf',O+'lo-pdfa.pdf')
def reportlab_():
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Table,Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.pdfgen import canvas
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    st=getSampleStyleSheet()
    SimpleDocTemplate(O+'reportlab.pdf').build([Paragraph(f'The <b>card</b> is {CARD}',st['Normal']),Table([['41111111','11111111'],['a','b']])])
    pdfmetrics.registerFont(TTFont('D','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'))
    c=canvas.Canvas(O+'reportlab-tt.pdf'); c.setFont('D',12); c.drawString(72,700,f'Картка {CARD} ї'); 
    for i,ch in enumerate(CARD): c.drawString(72+i*7.63,650,ch)
    c.save()
def fpdf_():
    from fpdf import FPDF
    for tt in (0,1):
        p=FPDF(); p.add_page()
        if tt: p.add_font('D',fname='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
        p.set_font('D' if tt else 'Helvetica',size=12); p.cell(text=f'The card is {CARD}'); p.output(O+f'fpdf-{tt}.pdf')
def mpl():
    import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
    for ft in (3,42):
        matplotlib.rcParams['pdf.fonttype']=ft; plt.figure(); plt.plot([1,2,3]); plt.title(f'A figure {CARD}'); plt.savefig(O+f'matplotlib-{ft}.pdf')
def cairo_():
    import cairo
    s=cairo.PDFSurface(O+'cairo.pdf',400,400); c=cairo.Context(s); c.select_font_face('DejaVu Sans'); c.set_font_size(12); c.move_to(20,50); c.show_text(f'Картка {CARD}'); c.select_font_face('Liberation Serif'); c.move_to(20,90); c.show_text('office fi '+CARD); s.finish()
def rsvg():
    open('/tmp/w/a.svg','w').write(f'<svg xmlns="http://www.w3.org/2000/svg" width="400" height="200"><text x="10" y="40">The card is {CARD}</text><circle cx="90" cy="90" r="20"/></svg>'); sh('rsvg-convert','-f','pdf','-o',O+'rsvg.pdf','/tmp/w/a.svg')
def typst_():
    import typst
    open('/tmp/w/a.typ','w').write(f'= Звіт\nThe card is {CARD}, office.\n$ x^2 + sum_(i=1)^n i $\n#table(columns:2,[41111111],[11111111])\n'); typst.compile('/tmp/w/a.typ',output=O+'typst.pdf')
tex=r'''\documentclass{article}%s\begin{document}\section{A title}The card is 4111111111111111 and an office file, ffi fl, ``quoted'' --- dash. Caf\'e. $\int_0^1 \sqrt{x^2+\alpha}\,dx = \sum_{i=1}^n \left(\frac{a}{b}\right) \to \infty$ \[ \left\{ \begin{array}{cc} 1&2\\3&4\end{array} \right. \] \begin{itemize}\item one \item two\end{itemize} \begin{tabular}{|c|c|}41111111&11111111\end{tabular} \textbf{bold 4111111111111111} \texttt{type 4111111111111111} \footnote{A note 4111111111111111}\end{document}'''
def latex():
    for eng,pre,n in (('pdflatex','','ot1'),('pdflatex',r'\usepackage[T1]{fontenc}\usepackage{lmodern}','t1'),('pdflatex',r'\usepackage{amsmath,amssymb,times}\usepackage{hyperref}','times'),('xelatex','','xe'),('lualatex','','lua')):
        try:
            open(f'/tmp/w/{n}.tex','w').write(tex%pre); sh(eng,'-interaction=batchmode','-output-directory=/tmp/w',f'/tmp/w/{n}.tex'); os.rename(f'/tmp/w/{n}.pdf',O+f'latex-{n}.pdf')
        except Exception as e: print('NOT MADE latex',n,e)
    sh('pandoc','-o',O+'pandoc.pdf','/tmp/w/p.html')
def gs_():
    for s,d in (('latex-ot1','a'),('lo-docx','b'),('reportlab','c'),('chrome-p','d')):
        sh('gs','-q','-dBATCH','-dNOPAUSE','-sDEVICE=pdfwrite',f'-sOutputFile={O}gs-{d}.pdf',O+s+'.pdf')
    sh('pdftops',O+'lo-docx.pdf','/tmp/w/a.ps'); sh('ps2pdf','/tmp/w/a.ps',O+'gs-ps.pdf')
def qpdf_():
    for a,n in ((['--linearize'],'linear'),(['--object-streams=generate'],'packed'),(['--object-streams=disable'],'plain'),(['--linearize','--object-streams=generate'],'linear-packed'),(['--encrypt','','o','256','--'],'locked'),(['--qdf'],'qdf')):
        sh('qpdf',*a,O+'lo-docx.pdf',O+f'qpdf-{n}.pdf')
def pypdf_():
    from pypdf import PdfReader,PdfWriter
    w=PdfWriter(clone_from=O+'chrome-p.pdf'); w.write(O+'pypdf.pdf')
for f in (chrome,wk,weasy,docx_,lo,reportlab_,fpdf_,mpl,cairo_,rsvg,typst_,latex,gs_,qpdf_,pypdf_): t(f)
P
/tmp/v/bin/python /tmp/made.py
find /tmp/c -name '*.pdf' -print0 | sort -z | xargs -0 target/release/examples/read > /tmp/out.jsonl
[ -x /tmp/read-why ] && find /tmp/c -name '*.pdf' -print0 | sort -z | xargs -0 /tmp/read-why >/dev/null 2>/tmp/why.txt || true
cat > /tmp/cmp.py <<'P'
import json,collections,re,subprocess,unicodedata,sys
from concurrent.futures import ThreadPoolExecutor
rows=[json.loads(l) for l in open('/tmp/out.jsonl')]; came=collections.Counter(); lost=[]
def flat(s): return ''.join(c for c in unicodedata.normalize('NFKD',s) if c.isalnum())
def prod(f):
    b=open(f,'rb').read(); 
    try: i=subprocess.run(['pdfinfo',f],capture_output=True,timeout=20).stdout.decode('utf8','replace')
    except Exception: return '?'
    m=re.search(r'Producer:\s*(.*)',i); return (m.group(1) if m else '-')[:45]
def theirs(f):
    out=[]
    for who,a in (('pdftotext',['pdftotext',f,'-']),('raw',['pdftotext','-raw',f,'-']),('pdfminer',['/tmp/v/bin/pdf2txt.py',f])):
        try: out.append((who,subprocess.run(a,capture_output=True,timeout=60).stdout.decode('utf8','replace')))
        except Exception as e: out.append((who,''))
    return out
why={}; last=''
try:
    for l in open('/tmp/why.txt',errors='replace'):
        if l.startswith('AT '): last=(last+' ; ' if last else '')+l[3:].strip()
        elif l.startswith('FILE '): why[l[5:].strip()]=last; last=''
except Exception as e: print('NO WHY',e)
def one(r):
    f=r['name']; p=prod(f)
    if not r['came'].startswith('read'): return r,p,[],[],None
    all_='\n'.join(r['texts']); ours=flat(all_); have=collections.Counter(ours); miss=[]; gone=[]; n=0
    for who,t in theirs(f):
        t=re.sub(r'\(cid:\d+\)','',t); need=collections.Counter(flat(t)); letters=[c for c in need if need[c]>have[c]]
        if letters: gone.append((who,''.join(letters)[:60]))
        for w in t.split():
            k=flat(w); n+=1
            if k and k not in ours and k[::-1] not in ours: miss.append((who,w[:40]))
    return r,p,miss,gone,n
with ThreadPoolExecutor(4) as e: res=list(e.map(one,rows))
where=collections.defaultdict(collections.Counter); by=collections.defaultdict(collections.Counter)
for r,p,miss,gone,n in res:
    d,b=r['name'].split('/')[3:5]; k=r['came'].split(',')[0]; where[d][k]+=1; by[re.sub(r'[\d.]+.*','',p)[:28]][k]+=1
    if k!='read': print('UNREAD',r['came'],d,b,'|',p,'|',why.get(r['name'],'')[-260:])
    elif d=='made': print('READ',b,r['came'],'|',p)
    if gone: print('  GONE',d,b,p,gone)
    if miss: print('  LOST',d,b,p,len(miss),n,miss[:5])
for d in where: print('COUNT',d,dict(where[d]))
for p,c in sorted(by.items(),key=lambda x:-sum(x[1].values()))[:45]: print('BY',p,dict(c))
print('SLOW',[(r['name'].split('/')[-1],r['took_us'],r['size']) for r in sorted(rows,key=lambda r:-r['took_us'])[:5]])
for r in rows:
    if '/made/' in r['name'] and r['came'].startswith('read') and '4111111111111111' not in '\n'.join(r['texts']): print('NO CARD',r['name'],[t[:200] for t in r['texts'][:2]])
P
/tmp/v/bin/python /tmp/cmp.py
