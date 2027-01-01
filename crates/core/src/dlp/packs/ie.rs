//! Ireland. Source: the European Commission, TIN Algorithms v7.00 (PPSN).

use super::super::check::weighted_sum;
use super::super::context::Word;
use super::super::Country;
use super::{
    any_case, digits, mixed, run, split, upper, valid_if, word, Class, KindSpec, Pack, SharedWords,
    Verdict,
};

const PPSN_WORDS: &[Word<'static>] = &[
    word("PPS number"),
    word("PPSN"),
    word("PPS no"),
    word("PPS"),
    word("personal public service number"),
    word("uimhir PSP"),
    word("Irish tax number"),
];

pub static PACK: Pack = Pack {
    id: "ie",
    country: Some(Country(*b"IE")),
    kinds: &[
        KindSpec {
            kind: "pii_ie_ppsn",
            class: Class::CheckedNeedsWord,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066", "https://www.revenue.ie/en/tax-professionals/tdm/stamp-duty/file-and-pay/chapter-03-tax-reference-numbers/tax-reference-numbers.pdf"],
            layouts: &[
                run(&[mixed(8)]),
                run(&[mixed(9)]),
                split(" -", &[digits(7), upper(1)]),
                split(" -", &[digits(7), upper(2)]),
            ],
            check: ppsn,
            words: PPSN_WORDS,
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // As it is typed in a hurry.
        KindSpec {
            kind: "pii_ie_ppsn",
            class: Class::CheckedNeedsWord,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066", "https://www.revenue.ie/en/tax-professionals/tdm/stamp-duty/file-and-pay/chapter-03-tax-reference-numbers/tax-reference-numbers.pdf"],
            layouts: &[run(&[any_case(8)]), run(&[any_case(9)])],
            check: ppsn,
            words: PPSN_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_ie_vat",
            class: Class::Organisation,
            // No rule for a check letter is published here.
            sources: &["https://www.revenue.ie/en/tax-professionals/tdm/value-added-tax/vat-information-exchange-system-VIES/vies-traders-manual.pdf"],
            layouts: &[run(&[mixed(9)]), run(&[mixed(10)]), run(&[mixed(11)])],
            check: vat,
            words: &[
                word("VAT number"),
                word("VAT no"),
                word("VAT registration number"),
                word("tax reference number"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// Seven digits, a check letter and, since 2013, one letter more.
fn has_the_check_letter(s: &[u8]) -> bool {
    const LETTERS: &[u8; 23] = b"WABCDEFGHIJKLMNOPQRSTUV";
    let second = match s.get(8) {
        None | Some(b'W') => 0,
        Some(letter @ b'A'..=b'I') => u32::from(letter - b'A' + 1),
        Some(_) => return false,
    };
    weighted_sum(&s[..7], &[8, 7, 6, 5, 4, 3, 2])
        .is_some_and(|sum| LETTERS[(sum + 9 * second) as usize % 23] == s[7])
}

/// With `H` for its second letter it is a company's, or that of a property tax.
fn ppsn(s: &[u8]) -> Verdict {
    valid_if(s.get(8) != Some(&b'H') && has_the_check_letter(s))
}

fn vat(s: &[u8]) -> Verdict {
    let Some(body) = s.strip_prefix(b"IE").filter(|body| body.len() > 7) else {
        return valid_if(s.get(8) == Some(&b'H') && has_the_check_letter(s));
    };
    let (digits, letters) = body.split_at(7);
    // An old one has a letter in the second place, and one at the end.
    let old = letters.len() == 1 && digits[1].is_ascii_uppercase();
    let is_digit = |(i, b): (usize, &u8)| b.is_ascii_digit() || (old && i == 1);
    valid_if(digits.iter().enumerate().all(is_digit) && letters.iter().all(u8::is_ascii_uppercase))
}
