//! France. Sources: xml.insee.fr (NIR, SIREN, SIRET), the European Commission,
//! TIN Algorithms v7.00 (SPI).

use super::super::check::{luhn, number};
use super::super::context::Word;
use super::super::Country;
use super::{
    acronym, digits, mixed, run, split, valid_if, word, Class, KindSpec, Pack, SharedWords, Verdict,
};

const NIR_WORDS: &[Word<'static>] = &[
    word("numéro de sécurité sociale"),
    word("numéro de sécu"),
    word("sécurité sociale"),
    word("numéro INSEE"),
    acronym("NIR"),
    word("NIRPP"),
];

pub static PACK: Pack = Pack {
    id: "fr",
    country: Some(Country(*b"FR")),
    kinds: &[
        KindSpec {
            kind: "pii_fr_nir",
            class: Class::Strong,
            sources: &["https://xml.insee.fr/schema/nir.html"],
            layouts: &[
                run(&[mixed(15)]),
                split(" ", &[mixed(13), digits(2)]),
                split(
                    " .-",
                    &[
                        digits(1),
                        digits(2),
                        digits(2),
                        mixed(2),
                        digits(3),
                        digits(3),
                        digits(2),
                    ],
                ),
                split(
                    " .-",
                    &[
                        digits(1),
                        digits(2),
                        digits(2),
                        mixed(2),
                        digits(6),
                        digits(2),
                    ],
                ),
                split(
                    " .-",
                    &[
                        digits(3),
                        digits(2),
                        mixed(2),
                        digits(3),
                        digits(3),
                        digits(2),
                    ],
                ),
            ],
            check: nir,
            words: &[
                word("numéro de sécurité sociale"),
                word("numéro de sécu"),
                word("sécurité sociale"),
                word("numéro INSEE"),
                acronym("NIR"),
                word("NIRPP"),
                // The key tells this one from other numbers, so a short name will do.
                word("sécu"),
                word("numéro sécu"),
                acronym("SS"),
                word("immatriculation"),
                word("carte vitale"),
                word("French social security number"),
            ],
            shared: &[SharedWords::SocialSecurity],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // The number itself, as it stands without its key: nothing to check it by.
        KindSpec {
            kind: "pii_fr_nir",
            class: Class::FormatOnly,
            sources: &["https://xml.insee.fr/schema/nir.html"],
            layouts: &[
                run(&[mixed(13)]),
                split(
                    " ",
                    &[
                        digits(1),
                        digits(2),
                        digits(2),
                        mixed(2),
                        digits(3),
                        digits(3),
                    ],
                ),
            ],
            check: nir_without_its_key,
            words: NIR_WORDS,
            shared: &[SharedWords::SocialSecurity],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_fr_spi",
            class: Class::Strong,
            sources: &["https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066", "https://www.impots.gouv.fr/sites/default/files/media/1_metier/3_partenaire/tiers_declarants/spi/algorithme_spi.pdf"],
            layouts: &[
                run(&[digits(13)]),
                split(
                    " ",
                    &[digits(2), digits(2), digits(3), digits(3), digits(3)],
                ),
            ],
            check: spi,
            words: &[
                word("numéro fiscal"),
                word("numéro fiscal de référence"),
                word("identifiant fiscal"),
                word("numéro SPI"),
                acronym("SPI"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &["3023217600053"],
        },
        KindSpec {
            kind: "pii_fr_siret",
            class: Class::Organisation,
            sources: &["https://xml.insee.fr/schema/siret.html"],
            layouts: &[
                run(&[digits(14)]),
                split(" ", &[digits(3), digits(3), digits(3), digits(5)]),
                split(" ", &[digits(9), digits(5)]),
            ],
            check: siret,
            words: &[acronym("SIRET"), word("numéro SIRET")],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &["73282932000074"],
        },
        KindSpec {
            kind: "pii_fr_siren",
            class: Class::Organisation,
            sources: &["https://xml.insee.fr/schema/siret.html"],
            layouts: &[
                run(&[digits(9)]),
                split(" ", &[digits(3), digits(3), digits(3)]),
            ],
            check: siren,
            words: &[acronym("SIREN"), word("numéro SIREN")],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &["732829320"],
        },
    ],
};

/// Thirteen characters and a key of two digits. A department of Corsica has a
/// letter, which counts as a zero with a million or two taken off. The month is
/// not looked at: a birth without a known one is given another number.
fn nir(s: &[u8]) -> Verdict {
    let mut body = s[..13].to_vec();
    let less = match (s[5], s[6]) {
        (b'2', b'A') => 1_000_000,
        (b'2', b'B') => 2_000_000,
        _ => 0,
    };
    if less > 0 {
        body[6] = b'0';
    }
    let (Some(n), Some(key)) = (number(&body), number(&s[13..])) else {
        return Verdict::No;
    };
    valid_if(matches!(s[0], b'1'..=b'4' | b'7' | b'8') && n > less && 97 - (n - less) % 97 == key)
}

fn nir_without_its_key(s: &[u8]) -> Verdict {
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    let department = digits(&s[5..7]) || matches!(&s[5..7], b"2A" | b"2B");
    valid_if(matches!(s[0], b'1' | b'2') && digits(&s[1..5]) && department && digits(&s[7..]))
}

fn spi(s: &[u8]) -> Verdict {
    let (body, key) = s.split_at(10);
    valid_if(s[0] <= b'3' && number(body).map(|n| n % 511) == number(key))
}

/// The establishments of La Poste have numbers that need not pass Luhn.
fn siret(s: &[u8]) -> Verdict {
    valid_if(s.starts_with(b"356000000") || luhn(s))
}

fn siren(s: &[u8]) -> Verdict {
    valid_if(luhn(s))
}
