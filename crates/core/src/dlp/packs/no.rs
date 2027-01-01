//! Norway. Sources: Skatteetaten, the rule in force and the one from 2032
//! (fodselsnummer), brreg.no (organisasjonsnummer).

use super::super::check::{number, real_date, weighted_sum};
use super::super::Country;
use super::{
    digits, run, split, valid_if, word, Class, KindSpec, Layout, Pack, SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "no",
    country: Some(Country(*b"NO")),
    kinds: &[
        KindSpec {
            kind: "pii_no_fnr",
            class: Class::Strong,
            sources: &["https://skatteetaten.github.io/folkeregisteret-api-dokumentasjon/nytt-fodselsnummer-fra-2032/"],
            layouts: &[
                run(&[digits(11)]),
                split(" -", &[digits(6), digits(5)]),
                // 02.01.32 99997
                Layout {
                    groups: &[digits(2), digits(2), digits(2), digits(5)],
                    seps: ". ",
                    uniform: false,
                },
            ],
            check: fodselsnummer,
            words: &[
                word("fødselsnummer"),
                word("fødselsnummeret"),
                word("foedselsnummer"),
                word("fødselsnr"),
                word("D-nummer"),
                word("D-nummeret"),
                word("personnummer"),
                word("personnummeret"),
                word("personnr"),
                word("Norwegian national ID number"),
                word("Norwegian national identity number"),
                word("Norwegian ID number"),
                word("Norwegian personal number"),
                // And `f.nr.`, whose letters are the same.
                word("FNR"),
            ],
            shared: &[SharedWords::NationalId],
            self_labelled: false,
            shadows_card: false,
            samples: &["02013299997", "30108299920"],
        },
        KindSpec {
            kind: "pii_no_orgnr",
            class: Class::Organisation,
            sources: &["https://www.brreg.no/?p=36889"],
            layouts: &[
                run(&[digits(9)]),
                split(" ", &[digits(3), digits(3), digits(3)]),
            ],
            check: orgnr,
            words: &[
                word("organisasjonsnummer"),
                word("organisasjonsnummeret"),
                word("organisasjonsnr"),
                word("org.nr"),
                word("orgnr"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &["923609016"],
        },
    ],
};

/// Forty is added to the day of who has no permanent number. From 2032 the first
/// check digit may leave one to three over.
fn fodselsnummer(s: &[u8]) -> Verdict {
    let part = |from: usize| number(&s[from..from + 2]).unwrap_or(0);
    let day = part(0);
    let day = if day > 40 { day - 40 } else { day };
    let first = weighted_sum(&s[..10], &[3, 7, 6, 1, 8, 9, 4, 5, 2, 1]);
    let second = weighted_sum(s, &[5, 4, 3, 2, 7, 6, 5, 4, 3, 2, 1]);
    valid_if(
        real_date(part(4), part(2), day)
            && first.is_some_and(|sum| sum % 11 <= 3)
            && second.is_some_and(|sum| sum.is_multiple_of(11)),
    )
}

fn orgnr(s: &[u8]) -> Verdict {
    let sum = weighted_sum(s, &[3, 2, 7, 6, 5, 4, 3, 2, 1]);
    valid_if(matches!(s[0], b'8' | b'9') && sum.is_some_and(|sum| sum.is_multiple_of(11)))
}
