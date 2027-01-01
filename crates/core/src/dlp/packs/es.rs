//! Spain. Source: the European Commission, TIN Algorithms v7.00 (DNI, NIE).

use super::super::check::number;
use super::super::context::Word;
use super::super::Country;
use super::{
    acronym, any_case, digits, format_only, mixed, run, split, upper, valid_if, word, Class,
    KindSpec, Layout, Pack, SharedWords, Verdict,
};

const DNI_WORDS: &[Word<'static>] = &[
    word("DNI"),
    acronym("NIF"),
    word("documento nacional de identidad"),
    word("número de identificación fiscal"),
    word("Spanish ID number"),
    word("Spanish national ID"),
    word("Spanish tax ID"),
];

pub static PACK: Pack = Pack {
    id: "es",
    country: Some(Country(*b"ES")),
    kinds: &[
        KindSpec {
            kind: "pii_es_dni",
            class: Class::CheckedNeedsWord,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066"],
            layouts: &[
                run(&[mixed(9)]),
                split("- ", &[mixed(8), upper(1)]),
                // 12.345.678-A
                Layout {
                    groups: &[digits(2), digits(3), digits(3), upper(1)],
                    seps: ".- ",
                    uniform: false,
                },
            ],
            check: dni,
            words: DNI_WORDS,
            shared: &[SharedWords::TaxId, SharedWords::NationalId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // As it is typed in a hurry.
        KindSpec {
            kind: "pii_es_dni",
            class: Class::CheckedNeedsWord,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066"],
            layouts: &[
                run(&[any_case(9)]),
                split("- ", &[any_case(8), any_case(1)]),
                Layout {
                    groups: &[digits(2), digits(3), digits(3), any_case(1)],
                    seps: ".- ",
                    uniform: false,
                },
            ],
            check: dni,
            words: DNI_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_es_nie",
            class: Class::CheckedNeedsWord,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066", "https://boe.es/boe/dias/2008/07/15/pdfs/A30880-30880.pdf"],
            layouts: &[
                run(&[mixed(9)]),
                split("-", &[upper(1), digits(7), upper(1)]),
            ],
            check: nie,
            words: &[
                acronym("NIE"),
                acronym("NIF"),
                word("número de identidad de extranjero"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_es_nie",
            class: Class::FormatOnly,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066", "https://boe.es/boe/dias/2008/07/15/pdfs/A30880-30880.pdf"],
            layouts: &[run(&[mixed(10)])],
            check: nie_of_old,
            words: &[
                acronym("NIE"),
                acronym("NIF"),
                word("número de identidad de extranjero"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_es_naf",
            class: Class::FormatOnly,
            // The last two digits are for control, and no rule for them is published here.
            sources: &["https://www.boe.es/buscar/act.php?id=BOE-A-2004-2591"],
            layouts: &[
                run(&[digits(12)]),
                split("/- ", &[digits(2), digits(8), digits(2)]),
            ],
            check: format_only,
            words: &[
                acronym("NAF"),
                acronym("NUSS"),
                word("número de afiliación"),
                word("número de la seguridad social"),
                word("seguridad social"),
                word("seg social"),
                word("Spanish social security number"),
            ],
            shared: &[SharedWords::SocialSecurity],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_es_nif",
            class: Class::Organisation,
            // The last character is for control, and no rule for it is published here.
            sources: &["https://www.boe.es/buscar/act.php?id=BOE-A-2008-3580"],
            layouts: &[run(&[mixed(9)])],
            check: nif,
            words: &[
                acronym("NIF"),
                acronym("CIF"),
                word("NIF de la empresa"),
                word("código de identificación fiscal"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// The last letter by the number before it.
fn has_the_check_letter(digits: &[u8], letter: u8) -> bool {
    const LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";
    number(digits).is_some_and(|n| LETTERS[(n % 23) as usize] == letter)
}

/// `K`, `L` and `M` stand for a zero.
fn dni(s: &[u8]) -> Verdict {
    let mut digits = s[..8].to_vec();
    if matches!(s[0], b'K'..=b'M') {
        digits[0] = b'0';
    }
    valid_if(has_the_check_letter(&digits, s[8]))
}

/// `X`, `Y` and `Z` stand for 0, 1 and 2.
fn nie(s: &[u8]) -> Verdict {
    let mut digits = s[..8].to_vec();
    match s[0] {
        letter @ b'X'..=b'Z' => digits[0] = b'0' + (letter - b'X'),
        _ => return Verdict::No,
    }
    valid_if(has_the_check_letter(&digits, s[8]))
}

/// With eight digits, as it was written before 2008.
fn nie_of_old(s: &[u8]) -> Verdict {
    valid_if(s[0] == b'X' && s[1..9].iter().all(u8::is_ascii_digit) && s[9].is_ascii_uppercase())
}

fn nif(s: &[u8]) -> Verdict {
    valid_if(
        b"ABCDEFGHJNPQRSUVW".contains(&s[0])
            && s[1..8].iter().all(u8::is_ascii_digit)
            && matches!(s[8], b'0'..=b'9' | b'A'..=b'J'),
    )
}
