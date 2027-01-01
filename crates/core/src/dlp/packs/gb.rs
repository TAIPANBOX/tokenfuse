//! The United Kingdom. Sources: the NHS Data Dictionary, HMRC NIM39110.

use super::super::check::weighted_sum;
use super::super::context::Word;
use super::super::Country;
use super::{
    acronym, any_case, digits, mixed, run, split, upper, valid_if, word, Class, KindSpec, Pack,
    Verdict,
};

const NINO_WORDS: &[Word<'static>] = &[
    word("National Insurance number"),
    word("National Insurance"),
    word("NI number"),
    word("NI no"),
    word("NINO"),
    acronym("NIN"),
    acronym("NI"),
];

pub static PACK: Pack = Pack {
    id: "gb",
    country: Some(Country(*b"GB")),
    kinds: &[
        KindSpec {
            kind: "pii_gb_nhs",
            class: Class::CheckedNeedsWord,
            sources: &["https://archive.datadictionary.nhs.uk/DD%20Release%20May%202024/attributes/nhs_number.html"],
            layouts: &[
                split(" -", &[digits(3), digits(3), digits(4)]),
                run(&[digits(10)]),
            ],
            check: nhs,
            words: &[word("NHS number"), word("NHS no"), acronym("NHS")],
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &["9434765919", "9434765870"],
        },
        KindSpec {
            kind: "pii_gb_nino",
            class: Class::StrictFormat,
            sources: &["https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110"],
            layouts: &[
                run(&[mixed(9)]),
                split(" -", &[upper(2), digits(2), digits(2), digits(2), upper(1)]),
                split(" -", &[upper(2), digits(6), upper(1)]),
            ],
            check: nino,
            words: NINO_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // As it is typed in a hurry.
        KindSpec {
            kind: "pii_gb_nino",
            class: Class::StrictFormat,
            sources: &["https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110"],
            layouts: &[
                run(&[any_case(9)]),
                split(" -", &[any_case(2), digits(2), digits(2), digits(2), any_case(1)]),
                split(" -", &[any_case(2), digits(6), any_case(1)]),
            ],
            check: nino,
            words: NINO_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

fn nhs(s: &[u8]) -> Verdict {
    const WEIGHTS: [u32; 10] = [10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
    valid_if(weighted_sum(s, &WEIGHTS).is_some_and(|sum| sum.is_multiple_of(11)))
}

/// Letters and prefixes that are never given out are refused, and with them the
/// `QQ` that HMRC writes in its examples.
fn nino(s: &[u8]) -> Verdict {
    const NEVER: [&[u8]; 7] = [b"BG", b"GB", b"KN", b"NK", b"NT", b"TN", b"ZZ"];
    let prefix = &s[..2];
    valid_if(
        prefix.iter().all(u8::is_ascii_uppercase)
            && !b"DFIQUV".contains(&s[0])
            && !b"DFIOQUV".contains(&s[1])
            && !NEVER.contains(&prefix)
            && s[2..8].iter().all(u8::is_ascii_digit)
            && matches!(s[8], b'A'..=b'D'),
    )
}
