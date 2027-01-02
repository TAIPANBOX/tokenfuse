//! The text of a file, when all of the file is understood (CLAUDE.md invariant 203).
//!
//! A scanner that reads a part of a file and calls the file clean is worse than one that
//! reads none of it. So every byte of a file has a place in the grammar of its format and
//! every part of it has a role from a closed list, or the file is not read. Nothing is
//! repaired or guessed, and at a limit there is no text at all. What is read is more than a
//! person sees: hidden text, deleted text, properties. Where readers differ in how they join
//! letters, each joining is given, and a finding in any of them counts.
#![forbid(unsafe_code)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used
)]

mod package;
mod pdf;
mod words;
mod xml;
mod zip;

/// What a file may take. At any of these it is not read.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The bytes of the file.
    pub file: usize,
    /// What one part of it may be once inflated.
    pub part: usize,
    /// The text of one reading of one part.
    pub text: usize,
    /// The parts of a package.
    pub entries: usize,
    /// How deep elements nest. The reader of XML keeps them on the stack.
    pub depth: usize,
    /// The elements and texts of one part, and the objects of one PDF.
    pub nodes: u32,
}

/// What is left for all files of one call together. A call may hold many small files that
/// each unpack to a large one, so each takes from what the last one left.
#[derive(Debug, Clone)]
pub struct Left {
    /// Bytes of parts that are unpacked and read.
    pub parts: usize,
    /// Bytes of text that is given back.
    pub texts: usize,
    /// Comparisons of names in the elements with those they are kept with and looked up in.
    pub names: usize,
    /// Bytes of pages that are drawn. What a page draws again is counted again.
    pub work: usize,
}

impl Default for Left {
    fn default() -> Self {
        Left {
            parts: 64 << 20,
            texts: 32 << 20,
            names: 1 << 29,
            work: 1 << 27,
        }
    }
}

/// Take `many` of what is left.
fn take(left: &mut usize, many: usize) -> Result<(), Why> {
    *left = left.checked_sub(many).ok_or(Why::TooLarge)?;
    Ok(())
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            file: MOST,
            part: 8 << 20,
            text: 8 << 20,
            entries: 4096,
            depth: 256,
            nodes: 2_000_000,
        }
    }
}

/// What a file is, as far as it was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Word,
    Pdf,
}

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It is no file of a kind that is read here.
    Kind,
    Encrypted,
    /// The archive is not one that every reader reads alike.
    Archive,
    /// A part is not plain XML.
    Xml,
    /// A part that holds something else: a macro, an embedded file, an unknown kind.
    Part,
    /// A PDF with a byte that belongs to nothing in it, or a table that does not agree with
    /// its bytes.
    Layout,
    /// A PDF that was saved over an older one, which is still in it.
    Revised,
    /// A stream that is packed in a way that is not known here, or is not what it says.
    Filter,
    /// A font that does not say which letters it shows.
    Font,
    /// A page that is drawn in a way that is not known here.
    Content,
    TooLarge,
    /// The reader failed. Said by who called it: it is not the fault of the file.
    Failed,
}

impl Why {
    /// For the one who sent the file, after "it". It quotes nothing of the file.
    pub fn said(self) -> &'static str {
        match self {
            Why::Kind => "is of no kind that is read",
            Why::Encrypted => "is encrypted",
            Why::Archive => "is packed in a way that two readers may read differently",
            Why::Xml => "has a part that is not plain XML",
            Why::Part => "holds a macro, an embedded file or a part of an unknown kind",
            Why::Layout => "is written in a way that two readers may read differently",
            Why::Revised => "was saved over an older version of itself",
            Why::Filter => "has a part that is packed in a way that is not read here",
            Why::Font => "has a font that does not say which letters it shows",
            Why::Content => "has a page that is drawn in a way that is not read here",
            Why::TooLarge => "is too large to be read",
            Why::Failed => "could not be read because the reader failed",
        }
    }
}

/// Whether a file has pictures, which nobody reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pictures {
    None,
    /// Beside its text.
    Some,
    /// It has no text beside them: a scan, as far as anybody can tell.
    Only,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Read {
        kind: Kind,
        texts: Vec<String>,
        pictures: Pictures,
    },
    Unread(Why),
}

/// The largest file that is read.
pub const MOST: usize = 32 << 20;

/// The first bytes of a file of Word, and of every other archive of its kind.
pub const WORD: &[u8] = zip::LOCAL;

/// The first bytes of a PDF.
pub const PDF: &[u8] = b"%PDF-";

/// Whether a file begins as one that may be read here.
pub fn is_candidate(begins: &[u8]) -> bool {
    begins.starts_with(WORD) || begins.starts_with(PDF)
}

/// Read a file, and take what it costs from what is left.
pub fn read(bytes: &[u8], limits: &Limits, left: &mut Left) -> Outcome {
    if !is_candidate(bytes) {
        return Outcome::Unread(Why::Kind);
    }
    if bytes.len() > limits.file {
        return Outcome::Unread(Why::TooLarge);
    }
    if bytes.starts_with(PDF) {
        return pdf::read(bytes, limits, left).unwrap_or_else(Outcome::Unread);
    }
    // Readers of PDF look for its mark behind other bytes, and would read another file here.
    if bytes.windows(PDF.len()).any(|few| few == PDF) {
        return Outcome::Unread(Why::Archive);
    }
    package::read(bytes, limits, left).unwrap_or_else(Outcome::Unread)
}
