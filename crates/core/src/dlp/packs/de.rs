//! Germany. Sources: ELSTER, "Pruefung der Steuer- und
//! Steueridentifikationsnummer"; GKV-Spitzenverband, annex 1 (KVNR).

use super::super::check::mod_11_10;
use super::super::context::Word;
use super::super::Country;
use super::{
    any_case, digits, mixed, run, split, valid_if, word, Class, KindSpec, Pack, SharedWords,
    Verdict,
};

const KVNR_WORDS: &[Word<'static>] = &[
    word("KVNR"),
    word("Krankenversichertennummer"),
    word("Krankenversicherungsnummer"),
    word("Versichertennummer"),
    word("Versicherten-Nr"),
    word("Krankenversicherungs-Nr"),
    word("health insurance number"),
];

pub static PACK: Pack = Pack {
    id: "de",
    country: Some(Country(*b"DE")),
    kinds: &[
        KindSpec {
            kind: "pii_de_steuer_id",
            class: Class::Strong,
            sources: &["https://download.elster.de/download/schnittstellen/Pruefung_der_Steuer_und_Steueridentifikatsnummer.pdf"],
            layouts: &[
                run(&[digits(11)]),
                split(" /", &[digits(2), digits(3), digits(3), digits(3)]),
            ],
            check: steuer_id,
            words: &[
                word("Steuer-ID"),
                word("Steuer-IdNr"),
                word("IdNr"),
                word("Steueridentifikationsnummer"),
                word("steuerliche Identifikationsnummer"),
                word("Identifikationsnummer"),
                word("Steuer-Identnummer"),
                word("Steuernummer"),
                word("Steuer-Nr"),
                word("German tax ID"),
                word("German tax number"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &["86095742719"],
        },
        KindSpec {
            kind: "pii_de_kvnr",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.gkv-datenaustausch.de/media/dokumente/kvnr/Anlage_1_20230102_Pruefziffernberechnung-KVNR.pdf"],
            layouts: &[run(&[mixed(10)])],
            check: kvnr,
            words: KVNR_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &["A000500015", "C000500021"],
        },
        // As it is typed in a hurry.
        KindSpec {
            kind: "pii_de_kvnr",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.gkv-datenaustausch.de/media/dokumente/kvnr/Anlage_1_20230102_Pruefziffernberechnung-KVNR.pdf"],
            layouts: &[run(&[any_case(10)])],
            check: kvnr,
            words: KVNR_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// Of the first ten digits one stands twice or three times, never three in a
/// row, and each of the others once.
fn steuer_id(s: &[u8]) -> Verdict {
    let body = &s[..10];
    let repeated: Vec<usize> = (b'0'..=b'9')
        .map(|d| body.iter().filter(|b| **b == d).count())
        .filter(|n| *n > 1)
        .collect();
    let in_a_row = body.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]);
    valid_if(s[0] != b'0' && matches!(repeated[..], [2 | 3]) && !in_a_row && mod_11_10(s))
}

/// The letter counts as its place in the alphabet, in two digits. Weights 1 and
/// 2 in turn, the digits of each product added up.
fn kvnr(s: &[u8]) -> Verdict {
    if !s[0].is_ascii_uppercase() || !s[1..].iter().all(u8::is_ascii_digit) {
        return Verdict::No;
    }
    let letter = s[0] - b'A' + 1;
    let sum: u32 = [letter / 10, letter % 10]
        .into_iter()
        .chain(s[1..9].iter().map(|b| b - b'0'))
        .zip([1, 2].into_iter().cycle())
        .map(|(d, weight)| u32::from(d * weight / 10 + d * weight % 10))
        .sum();
    valid_if(sum % 10 == u32::from(s[9] - b'0'))
}
