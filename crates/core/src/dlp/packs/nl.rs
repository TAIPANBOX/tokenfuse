//! The Netherlands. Source: the European Commission, TIN Algorithms v7.00 (BSN).

use super::super::check::weighted_sum;
use super::super::Country;
use super::{
    acronym, digits, format_only, mixed, run, split, valid_if, word, Class, KindSpec, Pack,
    SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "nl",
    country: Some(Country(*b"NL")),
    kinds: &[
        KindSpec {
            kind: "pii_nl_bsn",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.rvig.nl/sites/default/files/2023-12/Logisch%20Ontwerp%20BSN%202024.Q1.pdf", "https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066"],
            layouts: &[
                run(&[digits(9)]),
                run(&[digits(8)]),
                split(" .", &[digits(3), digits(3), digits(3)]),
                split(" .", &[digits(4), digits(2), digits(3)]),
                split(" .", &[digits(3), digits(2), digits(2), digits(2)]),
            ],
            check: bsn,
            words: &[
                word("BSN"),
                word("BSN-nummer"),
                word("burgerservicenummer"),
                word("sofinummer"),
                word("sofi-nr"),
                word("BSN-nr"),
                word("citizen service number"),
                word("Dutch tax number"),
                word("Dutch tax ID"),
                word("Dutch social security number"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &["174559434"],
        },
        // The VAT number for the tax office. That of somebody who trades alone is
        // their BSN, and nothing in it tells it from a company's.
        KindSpec {
            kind: "pii_nl_bsn",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.belastingdienst.nl/wps/wcm/connect/nl/btw/content/btw-identificatienummer-en-omzetbelastingnummer"],
            layouts: &[run(&[mixed(12)])],
            check: ob_number,
            words: &[word("omzetbelastingnummer"), word("ob-nummer")],
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_nl_btw",
            class: Class::Organisation,
            // No rule for a check digit is published here.
            sources: &["https://www.belastingdienst.nl/wps/wcm/connect/nl/btw/content/btw-identificatienummer-en-omzetbelastingnummer"],
            layouts: &[run(&[mixed(14)])],
            check: btw,
            words: &[
                word("btw-id"),
                word("btw-nummer"),
                word("btw-identificatienummer"),
                word("omzetbelastingnummer"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: true,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_nl_kvk",
            class: Class::Organisation,
            // No rule for a check digit is published here.
            sources: &["https://www.kvk.nl/en/about-the-business-register/kvk-number-all-you-need-to-know/"],
            layouts: &[run(&[digits(8)])],
            check: format_only,
            words: &[
                acronym("KVK"),
                word("KvK-nummer"),
                word("Kamer van Koophandel"),
                word("handelsregisternummer"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// Eight digits are nine with a zero left out in front.
fn bsn(s: &[u8]) -> Verdict {
    const WEIGHTS: [u32; 8] = [9, 8, 7, 6, 5, 4, 3, 2];
    let Some((check, body)) = s.split_last() else {
        return Verdict::No;
    };
    let sum = weighted_sum(body, &WEIGHTS[8 - body.len()..]);
    valid_if(sum.is_some_and(|sum| sum % 11 == u32::from(check - b'0')))
}

fn ob_number(s: &[u8]) -> Verdict {
    let (number, rest) = s.split_at(9);
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    if !digits(number) || rest[0] != b'B' || !digits(&rest[1..]) {
        return Verdict::No;
    }
    bsn(number)
}

fn btw(s: &[u8]) -> Verdict {
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    valid_if(s.starts_with(b"NL") && digits(&s[2..11]) && s[11] == b'B' && digits(&s[12..]))
}
