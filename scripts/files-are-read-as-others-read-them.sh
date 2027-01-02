#!/usr/bin/env bash
# The reader of files (invariant 203) against the files of other programs.
#
# Apache POI keeps some 135 Word files, 350 workbooks and 100 presentations that people sent
# it: old and new Office, LibreOffice, Google, broken and hostile ones. openpyxl, XlsxWriter,
# python-pptx and LibreOffice each make some more here. Each file goes through our reader,
# and each one it says it read goes through a second one, written here over the zip and XML
# modules of Python, and through openpyxl or python-pptx. Every paragraph, every cell and
# every number that these find has to stand in one of our texts, in one piece. Then the
# number of files that are read may not fall: a reader that refuses everything loses no word
# either. And all that was made here has to be read.
#
# The corpus is pinned by commit and is not kept here. It is fetched from GitHub, so this
# runs in CI (.github/workflows/files-read.yml) and not in the test suite. It needs soffice.
#
# Directories that are named are read too: files-are-read-as-others-read-them.sh ~/files
set -euo pipefail

CORPUS=https://github.com/apache/poi
AT=7ad0ba02c52eeb9581c1e869c3820780df3e3357
# How many of each kind were read when this was written. It may rise.
AT_LEAST=${FILES_READ_AT_LEAST:-docx=108 xlsx=FLOOR pptx=FLOOR}

command -v soffice >/dev/null || {
	echo "FAIL: soffice is not here, and its files are a part of what is judged"
	exit 1
}
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
git init -q "$work/poi"
git -C "$work/poi" sparse-checkout set test-data/document test-data/spreadsheet test-data/slideshow
git -C "$work/poi" fetch -q --depth 1 --filter=blob:none "$CORPUS" "$AT"
git -C "$work/poi" -c advice.detachedHead=false checkout -q FETCH_HEAD

python3 -m venv "$work/python"
"$work/python/bin/pip" install -q --no-deps --only-binary :all: openpyxl==3.1.5 et-xmlfile==2.0.0 \
	xlsxwriter==3.3.8 python-pptx==1.0.2 lxml==6.2.1 pillow==13.1.0 typing-extensions==4.16.0

mkdir "$work/made"
"$work/python/bin/python" - "$work/made" <<'PY'
import sys
import openpyxl, xlsxwriter
from openpyxl.chart import BarChart, Reference
from openpyxl.comments import Comment
from openpyxl.worksheet.datavalidation import DataValidation
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE
from pptx.util import Inches

to = sys.argv[1]
CARD = 4111111111111111

book = openpyxl.Workbook()
sheet = book.active
sheet.append(["Client", "Card", "Since", "Share"])
sheet.append(["Олена & Co <ltd>", CARD, "2024-01-01", 0.25])
sheet.append(["  two\nlines ", 4.2e-7, None, "=SUM(B2:B3)"])
sheet["E1"] = 12345678
sheet["E1"].number_format = "000\\-00\\-0000"
sheet["A1"].comment = Comment("a comment in two\nlines", "An author")
sheet.oddHeader.left.text = "a header"
sheet.add_data_validation(DataValidation(type="list", formula1='"yes,no"', allow_blank=True))
chart = BarChart()
chart.add_data(Reference(sheet, min_col=2, min_row=1, max_row=3), titles_from_data=True)
sheet.add_chart(chart, "G2")
hidden = book.create_sheet("Hidden")
hidden.sheet_state = "veryHidden"
hidden["A1"] = "behind the others"
book.save(f"{to}/openpyxl.xlsx")

for name, options in (("table", {}), ("constant", {"constant_memory": True})):
    book = xlsxwriter.Workbook(f"{to}/xlsxwriter-{name}.xlsx", options)
    sheet = book.add_worksheet("Data")
    bold = book.add_format({"bold": True})
    sheet.write_row(0, 0, ["Name", "Number", "Note"])
    sheet.write_row(1, 0, ["Jane", CARD, "_x0041_ is no letter"])
    sheet.write_rich_string(2, 0, "4111", bold, "1111", "11111111")
    sheet.write_formula(3, 1, '=B2&""', None, str(CARD))
    sheet.write_comment(0, 0, "a comment")
    sheet.insert_textbox(5, 5, "a box")
    sheet.set_header("&L&\"Arial,Bold\"a header&R&P")
    chart = book.add_chart({"type": "column"})
    chart.add_series({"values": "=Data!$B$2:$B$4", "name": "a series"})
    sheet.insert_chart("H2", chart)
    if not options:
        sheet.add_table(10, 0, 12, 1, {"columns": [{"header": "one"}, {"header": "two"}]})
    book.close()

show = Presentation()
slide = show.slides.add_slide(show.slide_layouts[5])
slide.shapes.title.text = "A title\nin two lines"
box = slide.shapes.add_textbox(Inches(1), Inches(1), Inches(4), Inches(1)).text_frame
for run in ("4111", "1111", "11111111"):
    box.paragraphs[0].add_run().text = run
table = slide.shapes.add_table(2, 2, Inches(1), Inches(3), Inches(4), Inches(1)).table
for i, cell in enumerate(table.iter_cells()):
    cell.text = f"cell {i}"
data = CategoryChartData()
data.categories = ["East", "West"]
data.add_series("Sales", (19.2, CARD))
slide.shapes.add_chart(XL_CHART_TYPE.PIE, Inches(5), Inches(1), Inches(3), Inches(3), data)
slide.notes_slide.notes_text_frame.text = "what to say"
show.save(f"{to}/python-pptx.pptx")
PY
# LibreOffice reads what the others made and writes it in its own way.
for kind in xlsx pptx; do
	soffice --headless --convert-to "$kind" --outdir "$work/office-$kind" "$work"/made/*."$kind" >/dev/null 2>&1
	for file in "$work/office-$kind"/*; do
		mv "$file" "$work/made/libreoffice-$(basename "$file")"
	done
done

cargo build -q --release -p tokenfuse-filetext --example read
find "$work/poi/test-data" "$work/made" "$@" -type f \
	\( -name '*.docx' -o -name '*.dotx' -o -name '*.xlsx' -o -name '*.xltx' \
	-o -name '*.pptx' -o -name '*.potx' -o -name '*.ppsx' \) -print0 |
	sort -z | xargs -0 "${CARGO_TARGET_DIR:-target}/release/examples/read" >"$work/read.jsonl"

"$work/python/bin/python" - "$work/read.jsonl" "$work/made" "$AT_LEAST" <<'PY'
import collections, decimal, io, json, os, re, sys, warnings, zipfile
import xml.etree.ElementTree as tree

import openpyxl, pptx

warnings.simplefilter("ignore")


def both(name):
    main, strict = "http://schemas.openxmlformats.org/", "http://purl.oclc.org/ooxml/"
    return (f"{{{main}{name}/2006/main}}", f"{{{strict}{name}/main}}")


W, S, A = both("wordprocessingml"), both("spreadsheetml"), both("drawingml")
# What ends a piece of a paragraph for the simplest reader.
CUTS = ("tab", "ptab", "br", "cr", "sym", "noBreakHyphen", "instrText", "delText", "delInstrText")


def called(node, *of):
    """The name of an element of one of these vocabularies."""
    of = of or W + S + A
    return node.tag.rsplit("}", 1)[-1] if node.tag.startswith(of) else ""


def pieces(node):
    """The words of a paragraph as the simplest reader takes them: every t below it."""
    # A box stands inside a paragraph with paragraphs of its own, which come by themselves,
    # and what is said twice is no one text.
    inside = [n for n in node.iter() if n is not node]
    if any(n.tag == node.tag or n.tag.endswith("}AlternateContent") for n in inside):
        return
    line = ""
    for n in inside:
        if called(n) == "t":
            line += n.text or ""
        elif called(n) in CUTS:
            yield line
            line = ""
    yield line


def digits(value):
    """A number that is whole, in the digits it has."""
    try:
        number = decimal.Decimal(value.strip())
    except decimal.InvalidOperation:
        return None
    small = number.is_finite() and abs(number.adjusted()) <= 40
    return f"{number:f}".split(".")[0].lstrip("-") if small and number == number.to_integral_value() else None


def by_hand(file):
    """Each paragraph, each text of a cell, each value and each formula of an office file."""
    with zipfile.ZipFile(file) as file:
        for part in file.namelist():
            if part.endswith(".xlsx"):
                for where, line in by_hand(io.BytesIO(file.read(part))):
                    yield f"{part} {where}", line
            if not (part.startswith(("word/", "xl/", "ppt/")) and part.endswith(".xml")):
                continue
            root = tree.fromstring(file.read(part))
            aloud = {id(t) for n in root.iter() if called(n, *S) == "rPh" for t in n.iter()}
            for node in root.iter():
                if node.tag in [n + "p" for n in W + A]:
                    for line in pieces(node):
                        yield part, line
                elif called(node, *S) in ("si", "is") or (called(node, *S) == "text"):
                    texts = [n for n in node.iter() if called(n, *S) == "t" and id(n) not in aloud]
                    yield part, "".join(n.text or "" for n in texts)
                elif called(node, *S) in ("v", "f"):
                    yield part, node.text or ""
                    if called(node, *S) == "v" and re.search("[eE]", node.text or ""):
                        yield part, digits(node.text) or ""


def by_openpyxl(name):
    book = openpyxl.load_workbook(name)
    for sheet in book.worksheets:
        yield "title", sheet.title
        for row in sheet.iter_rows():
            for cell in row:
                value = cell.value
                if isinstance(value, (str, int)) and not isinstance(value, bool):
                    yield f"{sheet.title} {cell.coordinate}", str(value)
                if cell.comment:
                    yield f"{sheet.title} {cell.coordinate}", cell.comment.text


def by_pptx(name):
    def of(shapes):
        for shape in shapes:
            if shape.shape_type == pptx.enum.shapes.MSO_SHAPE_TYPE.GROUP:
                yield from of(shape.shapes)
            if shape.has_text_frame:
                yield from (p.text for p in shape.text_frame.paragraphs)
            if getattr(shape, "has_table", False) and shape.has_table:
                yield from (cell.text for cell in shape.table.iter_cells())

    for number, slide in enumerate(pptx.Presentation(name).slides, 1):
        yield from ((f"slide {number}", text) for text in of(slide.shapes))
        if slide.has_notes_slide:
            yield from ((f"notes {number}", text) for text in of(slide.notes_slide.shapes))


KINDS = {"docx": "docx", "dotx": "docx", "xlsx": "xlsx", "xltx": "xlsx",
         "pptx": "pptx", "potx": "pptx", "ppsx": "pptx"}
OTHERS = {"docx": [by_hand], "xlsx": [by_hand, by_openpyxl], "pptx": [by_hand, by_pptx]}


def kind_of(name):
    return KINDS[name.rsplit(".", 1)[-1]]


def kinds_of_parts(name):
    """What the parts of a file say they are, without the two that need no word."""
    try:
        with zipfile.ZipFile(name) as file:
            types = tree.fromstring(file.read("[Content_Types].xml"))
    except Exception as why:
        return type(why).__name__
    all_of_them = {t.get("ContentType", "") for t in types}
    return sorted(t for t in all_of_them if not t.endswith("xml") and not t.startswith("image/"))


rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
came = collections.defaultdict(collections.Counter)
lost, compared, alone, unread_here = [], collections.Counter(), collections.Counter(), []
for row in rows:
    name, kind = os.path.basename(row["name"]), kind_of(row["name"])
    came[kind][row["came"]] += 1
    if not row["came"].startswith("read"):
        print(f"not read ({row['came']}): {name} {kinds_of_parts(row['name'])}")
        if row["name"].startswith(sys.argv[2]):
            unread_here.append(name)
        continue
    # Our texts with each end of a line in one spelling, as XML has it.
    texts = [re.sub("\r\n?", "\n", text) for text in row["texts"]]
    # Most of them are a line or a cell of ours, and looking for one in every text is slow.
    known = {piece for text in texts for piece in re.split("[\n\t]", text)}
    for reader in OTHERS[kind]:
        try:
            found = list(reader(row["name"]))
        except Exception as why:
            alone[f"{reader.__name__}: {type(why).__name__}"] += 1
            continue
        for where, text in found:
            # A line break is one to us too, and no reader has to spell it as we do.
            for line in re.split("[\r\n\v]+", text):
                if line.strip():
                    compared[kind] += 1
                    if line not in known and not any(line in text for text in texts):
                        lost.append(f"{name} {reader.__name__} {where}: {line[:100]!r}")
for kind, counts in came.items():
    print(kind, dict(counts), f"{compared[kind]} compared")
print("could not be read by the others:", dict(alone))
for line in lost[:60]:
    print("LOST", line)
wrong = []
if lost:
    wrong.append(f"{len(lost)} text(s) of files that were read are in none of ours")
if unread_here:
    wrong.append(f"what other programs made here was not read: {unread_here}")
for kind, least in (pair.split("=") for pair in sys.argv[3].split()):
    read = sum(many for what, many in came[kind].items() if what.startswith("read"))
    if read < int(least):
        wrong.append(f"{read} {kind} files were read, and it was {least}")
    if compared[kind] < 1000:
        wrong.append(f"only {compared[kind]} texts of {kind} were compared, so nothing was judged")
if wrong:
    sys.exit("FAIL: " + "; ".join(wrong))
print(f"OK: {len(rows)} files, {sum(compared.values())} texts of those that were read were found")
PY
