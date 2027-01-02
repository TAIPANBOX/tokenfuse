//! PDF files written object by object, so that each trap is one that a writer chose.
use std::collections::BTreeMap;
use std::io::Write as _;

/// The first line, and the one that says that bytes follow.
const BEGINS: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";

/// A file with one page: 1 is its catalog, 2 the list of its pages, 3 the page, 4 what it
/// draws and 5 its font, which is called `F1`.
#[derive(Clone)]
pub struct Pdf {
    pub objects: BTreeMap<u32, Vec<u8>>,
    /// What the trailer says beside the size and the root.
    pub trailer: String,
}

/// The bytes of a stream with what its dictionary says.
pub fn stream(says: &str, bytes: impl AsRef<[u8]>) -> Vec<u8> {
    let bytes = bytes.as_ref();
    let mut all = format!("<<{says}/Length {}>>\nstream\n", bytes.len()).into_bytes();
    all.extend(bytes);
    all.extend(b"\nendstream");
    all
}

pub fn flated(bytes: impl AsRef<[u8]>) -> Vec<u8> {
    let mut to = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    to.write_all(bytes.as_ref()).unwrap();
    to.finish().unwrap()
}

/// In the letters of ASCII85, with their end.
pub fn in_letters(bytes: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    for four in bytes.chunks(4) {
        let mut whole = [0; 4];
        whole[..four.len()].copy_from_slice(four);
        let mut number = u32::from_be_bytes(whole);
        let mut five = [0; 5];
        for digit in five.iter_mut().rev() {
            *digit = (number % 85) as u8 + b'!';
            number /= 85;
        }
        all.extend(&five[..=four.len()]);
    }
    all.extend(b"~>");
    all
}

/// What shows `text` in a line of its own.
pub fn shown(text: &str) -> String {
    format!("BT /F1 12 Tf 72 700 Td ({text}) Tj ET\n")
}

impl Pdf {
    pub fn of(content: impl AsRef<[u8]>) -> Pdf {
        Pdf::drawing(stream("", content))
    }

    /// A page whose content is this object.
    pub fn drawing(content: Vec<u8>) -> Pdf {
        Pdf {
            objects: BTreeMap::new(),
            trailer: String::new(),
        }
        .with(1, "<</Type/Catalog/Pages 2 0 R>>")
        .with(2, "<</Type/Pages/Kids[3 0 R]/Count 1>>")
        .with(3, "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>")
        .with(4, content)
        .with(5, "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>")
    }

    /// The same with one object more, or with another in its place.
    pub fn with(mut self, number: u32, body: impl AsRef<[u8]>) -> Pdf {
        self.objects.insert(number, body.as_ref().to_vec());
        self
    }

    /// The page with more in its resources and in itself.
    pub fn page(self, resources: &str, more: &str) -> Pdf {
        self.with(3, format!("<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>{resources}>>{more}>>"))
    }

    pub fn trailing(mut self, more: &str) -> Pdf {
        self.trailer += more;
        self
    }

    /// The objects as they stand in a file, and where each begins.
    pub fn body(&self) -> (Vec<u8>, BTreeMap<u32, usize>) {
        let mut out = BEGINS.to_vec();
        let mut at = BTreeMap::new();
        for (number, body) in &self.objects {
            at.insert(*number, out.len());
            out.extend(format!("{number} 0 obj\n").bytes());
            out.extend(body);
            out.extend(b"\nendobj\n");
        }
        (out, at)
    }

    pub fn bytes(&self) -> Vec<u8> {
        let (mut out, at) = self.body();
        let more = format!("/Root 1 0 R{}", self.trailer);
        finish(&mut out, &at, &more);
        out
    }

    /// With every object that is no stream packed in one, and a table that is a stream.
    pub fn packed(&self) -> Vec<u8> {
        let is_stream = |body: &[u8]| body.windows(7).any(|few| few == b"stream\n");
        let (streams, plain): (BTreeMap<_, _>, BTreeMap<_, _>) = self
            .objects
            .clone()
            .into_iter()
            .partition(|(_, body)| is_stream(body));
        let most = self.objects.keys().max().unwrap();
        let (pack, table) = (most + 1, most + 2);
        let (mut numbers, mut inside) = (String::new(), Vec::new());
        for (number, body) in &plain {
            numbers += &format!("{number} {} ", inside.len());
            inside.extend(body);
            inside.push(b' ');
        }
        let says = format!(
            "/Type/ObjStm/N {}/First {}/Filter/FlateDecode",
            plain.len(),
            numbers.len()
        );
        let whole = [numbers.into_bytes(), inside].concat();
        let all = Pdf {
            objects: streams,
            trailer: String::new(),
        }
        .with(pack, stream(&says, flated(whole)));
        let (mut out, mut at) = all.body();
        at.insert(table, out.len());
        let mut rows = Vec::new();
        let mut before = [0_u8; 5];
        for number in 0..=table {
            let row: [u8; 5] = if let Some(at) = at.get(&number) {
                let at = (*at as u32).to_be_bytes();
                [1, at[1], at[2], at[3], 0]
            } else if let Some(index) = plain.keys().position(|n| *n == number) {
                [2, 0, 0, pack as u8, index as u8]
            } else {
                [0; 5]
            };
            // Each byte as what it is more than the one above it.
            rows.push(2);
            rows.extend(row.iter().zip(before).map(|(a, b)| a.wrapping_sub(b)));
            before = row;
        }
        let says = format!(
            "/Type/XRef/Size {}/W[1 3 1]/Root 1 0 R{}/Filter/FlateDecode/DecodeParms<</Predictor 12/Columns 5>>",
            table + 1, self.trailer
        );
        let begins = out.len();
        out.extend(format!("{table} 0 obj\n").bytes());
        out.extend(stream(&says, flated(rows)));
        out.extend(format!("\nendobj\nstartxref\n{begins}\n%%EOF\n").bytes());
        out
    }
}

/// A table of these objects, the trailer and the end of a file.
pub fn finish(out: &mut Vec<u8>, at: &BTreeMap<u32, usize>, more: &str) {
    let begins = out.len();
    let size = at.keys().max().unwrap() + 1;
    out.extend(format!("xref\n0 {size}\n").bytes());
    for number in 0..size {
        let row = match at.get(&number) {
            Some(at) => format!("{at:010} 00000 n \n"),
            None => "0000000000 65535 f \n".to_string(),
        };
        out.extend(row.bytes());
    }
    out.extend(format!("trailer\n<</Size {size}{more}>>\nstartxref\n{begins}\n%%EOF\n").bytes());
}

/// A font of two bytes a letter with this table, which is object 6.
pub fn wide(file: Pdf, encoding: &str, table: Option<&str>) -> Pdf {
    let letters = table.map_or("", |_| "/ToUnicode 6 0 R");
    let file = file
        .with(5, format!("<</Type/Font/Subtype/Type0/BaseFont/A/Encoding/{encoding}/DescendantFonts[7 0 R]{letters}>>"))
        .with(7, "<</Type/Font/Subtype/CIDFontType2/BaseFont/A/CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>/DW 500>>");
    match table {
        Some(table) => file.with(6, stream("", table)),
        None => file,
    }
}

/// A table of letters with this between its ends.
pub fn table(takes: usize, inside: &str) -> String {
    let (least, most) = ("0".repeat(takes * 2), "F".repeat(takes * 2));
    format!(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo <</Registry (Adobe) /Ordering (UCS) /Supplement 0>> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<{least}> <{most}>\nendcodespacerange\n{inside}\n\
         endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"
    )
}
