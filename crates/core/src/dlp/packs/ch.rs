//! Switzerland. Sources: the Central Compensation Office (AHV), eCH-0097 (UID).

use super::super::check::{ean13, weighted_sum};
use super::super::Country;
use super::{
    acronym, digits, mixed, run, split, upper, valid_if, word, Class, KindSpec, Layout, Pack,
    SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "ch",
    country: Some(Country(*b"CH")),
    kinds: &[
        KindSpec {
            kind: "pii_ch_ahv",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.zas.admin.ch/de/ahv-nummer-identifikator"],
            layouts: &[
                split(". ", &[digits(3), digits(4), digits(4), digits(2)]),
                run(&[digits(13)]),
            ],
            check: ahv,
            words: &[
                acronym("AHV"),
                word("AHV-Nummer"),
                word("AHV-Nr"),
                acronym("AVS"),
                word("numéro AVS"),
                word("no AVS"),
                word("num AVS"),
                word("numéro d'assuré"),
                word("numero d'assicurato"),
                word("Versichertennummer"),
                word("Sozialversicherungsnummer"),
                acronym("OASI"),
                word("OASI number"),
                word("Swiss social security number"),
            ],
            shared: &[SharedWords::SocialSecurity],
            self_labelled: false,
            shadows_card: true,
            samples: &["7569217076985", "7561234567897"],
        },
        KindSpec {
            kind: "pii_ch_uid",
            class: Class::Organisation,
            sources: &["https://www.ech.ch/sites/default/files/dosvers/hauptdokument/STAN_d_DEF_2021-07-02_eCH-0097_V5.2.0_Datenstandard%20Unternehmensidentifikation.pdf"],
            layouts: &[
                Layout {
                    groups: &[upper(3), digits(3), digits(3), digits(3)],
                    seps: "-.",
                    uniform: false,
                },
                split("-", &[upper(3), digits(9)]),
                run(&[mixed(12)]),
            ],
            check: uid,
            words: &[
                acronym("UID"),
                word("UID-Nummer"),
                word("Unternehmens-Identifikationsnummer"),
                acronym("IDE"),
                acronym("IDI"),
                word("MWST-Nr"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: true,
            shadows_card: false,
            samples: &["CHE109322551"],
        },
    ],
};

fn ahv(s: &[u8]) -> Verdict {
    valid_if(s.starts_with(b"756") && ean13(s))
}

/// A number whose check digit would be ten is never given out.
fn uid(s: &[u8]) -> Verdict {
    let Some(digits) = s.strip_prefix(b"CHE") else {
        return Verdict::No;
    };
    let sum = weighted_sum(&digits[..8], &[5, 4, 3, 2, 7, 6, 5, 4]);
    valid_if(
        digits[8].is_ascii_digit()
            && sum.is_some_and(|sum| (11 - sum % 11) % 11 == u32::from(digits[8] - b'0')),
    )
}
