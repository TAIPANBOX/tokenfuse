//! What a country's numbers look like, as data. A new country is one file with
//! a [`Pack`] in it and one line in [`ALL`]; the engine names none of them.

use super::context::Word;
use super::lex::{Chars, Group, Layout};
use super::Country;

mod ch;
mod de;
mod dk;
mod es;
mod fr;
mod gb;
mod ie;
mod it;
mod nl;
mod no;
mod se;
#[cfg(test)]
mod tests;
mod ua;
mod us;

/// How much a number proves by itself, which decides what a word beside it is
/// needed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A checksum and more: High with its word, Medium without.
    Strong,
    /// A checksum that an ordinary number passes now and then: High with its
    /// word, nothing without.
    CheckedNeedsWord,
    /// No checksum, but a format most numbers do not fit: the same.
    StrictFormat,
    /// Digits of the right length: Medium with its word, nothing without.
    FormatOnly,
    /// A company's number, no person's: Medium with its word, nothing without.
    Organisation,
}

/// What a number's own rule says about its compact form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    No,
    /// The format fits and the check digit does not. Only a [`Class::Strong`]
    /// number with its word is still worth recording then.
    Weak,
    Valid,
}

/// English words that belong to no country. A kind joins the groups it is
/// called by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedWords {
    TaxId,
    SocialSecurity,
    NationalId,
    CompanyId,
}

const fn word(text: &'static str) -> Word<'static> {
    Word {
        text,
        acronym: false,
    }
}

const fn acronym(text: &'static str) -> Word<'static> {
    Word {
        text,
        acronym: true,
    }
}

const fn digits(len: u8) -> Group {
    Group {
        len,
        chars: Chars::Digits,
    }
}

const fn upper(len: u8) -> Group {
    Group {
        len,
        chars: Chars::Upper,
    }
}

const fn mixed(len: u8) -> Group {
    Group {
        len,
        chars: Chars::UpperOrDigit,
    }
}

/// Letters of either case, one of them small.
const fn any_case(len: u8) -> Group {
    Group {
        len,
        chars: Chars::AnyCase,
    }
}

/// Written in one piece.
const fn run(groups: &'static [Group]) -> Layout {
    Layout {
        groups,
        seps: "",
        uniform: false,
    }
}

/// Written in groups, with one of `seps` between them, the same throughout.
const fn split(seps: &'static str, groups: &'static [Group]) -> Layout {
    Layout {
        groups,
        seps,
        uniform: true,
    }
}

fn valid_if(fits: bool) -> Verdict {
    if fits {
        Verdict::Valid
    } else {
        Verdict::No
    }
}

/// For a number with no rule of its own past its length.
fn format_only(_: &[u8]) -> Verdict {
    Verdict::Valid
}

impl SharedWords {
    pub(super) fn words(self) -> &'static [Word<'static>] {
        match self {
            SharedWords::TaxId => {
                const {
                    &[
                        word("tax id"),
                        word("tax number"),
                        word("tax identification number"),
                        word("taxpayer identification number"),
                        word("taxpayer id"),
                        Word {
                            text: "TIN",
                            acronym: true,
                        },
                    ]
                }
            }
            SharedWords::SocialSecurity => {
                const {
                    &[
                        word("social security number"),
                        word("social insurance number"),
                    ]
                }
            }
            SharedWords::NationalId => {
                const {
                    &[
                        word("national id"),
                        word("national identity number"),
                        word("personal identity number"),
                        word("personal number"),
                        word("id number"),
                    ]
                }
            }
            SharedWords::CompanyId => {
                const {
                    &[
                        word("company number"),
                        word("company registration number"),
                        word("VAT number"),
                        word("VAT id"),
                    ]
                }
            }
        }
    }
}

/// One kind of number, or one way it is written when that way is worth less.
#[derive(Debug)]
pub struct KindSpec {
    pub kind: &'static str,
    pub class: Class,
    /// The documents of the authority that its format and its rule are from.
    pub sources: &'static [&'static str],
    pub layouts: &'static [Layout],
    /// Takes the compact form, which fits one of the layouts.
    pub check: fn(&[u8]) -> Verdict,
    pub words: &'static [Word<'static>],
    pub shared: &'static [SharedWords],
    /// The number carries its own label, as `CHE-109.322.551` does.
    pub self_labelled: bool,
    /// A valid one is never a card, whatever Luhn says of it.
    pub shadows_card: bool,
    /// Published examples, compact.
    pub samples: &'static [&'static str],
}

/// The numbers of one country.
#[derive(Debug)]
pub struct Pack {
    /// What the operator turns it on by: `nl`.
    pub id: &'static str,
    pub country: Option<Country>,
    pub kinds: &'static [KindSpec],
}

/// Every pack there is, in the order that settles a tie.
pub static ALL: &[&Pack] = &[
    &ua::PACK,
    &de::PACK,
    &us::PACK,
    &gb::PACK,
    &ch::PACK,
    &nl::PACK,
    &ie::PACK,
    &fr::PACK,
    &es::PACK,
    &it::PACK,
    &dk::PACK,
    &se::PACK,
    &no::PACK,
];
