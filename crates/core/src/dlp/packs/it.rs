//! Italy. Source: the decree of 23 December 1976, articles 2 to 7 (codice
//! fiscale) and 9 (partita IVA).

use super::super::check::luhn;
use super::super::context::Word;
use super::super::Country;
use super::{
    acronym, any_case, digits, mixed, run, split, upper, valid_if, word, Class, KindSpec, Pack,
    SharedWords, Verdict,
};

const CF_WORDS: &[Word<'static>] = &[
    word("codice fiscale"),
    word("cod. fisc."),
    word("cod. fiscale"),
    word("fiscal code"),
    word("Italian tax code"),
    word("Italian tax ID"),
    word("tessera sanitaria"),
    acronym("C.F."),
    acronym("CF"),
];

pub static PACK: Pack = Pack {
    id: "it",
    country: Some(Country(*b"IT")),
    kinds: &[
        KindSpec {
            kind: "pii_it_cf",
            class: Class::Strong,
            sources: &["https://www.gazzettaufficiale.it/atto/serie_generale/caricaArticolo?art.progressivo=0&art.idArticolo=1&art.versione=1&art.codiceRedazionale=097A2438&art.dataPubblicazioneGazzetta=1997-04-02&art.idGruppo=0&art.idSottoArticolo1=10&art.idSottoArticolo=1&art.flagTipoArticolo=1"],
            layouts: &[
                run(&[mixed(16)]),
                split(" ", &[upper(6), mixed(5), mixed(5)]),
                split(" ", &[upper(3), upper(3), mixed(5), mixed(5)]),
            ],
            check: codice_fiscale,
            words: CF_WORDS,
            shared: &[SharedWords::TaxId, SharedWords::NationalId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // As it is typed in a hurry.
        KindSpec {
            kind: "pii_it_cf",
            class: Class::CheckedNeedsWord,
            sources: &["https://www.gazzettaufficiale.it/atto/serie_generale/caricaArticolo?art.progressivo=0&art.idArticolo=1&art.versione=1&art.codiceRedazionale=097A2438&art.dataPubblicazioneGazzetta=1997-04-02&art.idGruppo=0&art.idSottoArticolo1=10&art.idSottoArticolo=1&art.flagTipoArticolo=1"],
            layouts: &[run(&[any_case(16)])],
            check: codice_fiscale,
            words: CF_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        // A person may have one of eleven digits for a time, article 10, and so
        // may an association for good: it is named and not acted on.
        KindSpec {
            kind: "pii_it_cf",
            class: Class::FormatOnly,
            sources: &["https://www.gazzettaufficiale.it/atto/serie_generale/caricaArticolo?art.progressivo=0&art.idArticolo=1&art.versione=1&art.codiceRedazionale=097A2438&art.dataPubblicazioneGazzetta=1997-04-02&art.idGruppo=0&art.idSottoArticolo1=10&art.idSottoArticolo=1&art.flagTipoArticolo=1"],
            layouts: &[run(&[digits(11)])],
            check: partita_iva,
            words: CF_WORDS,
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_it_piva",
            class: Class::Organisation,
            // The rule is that of the eleven digits given to whoever is not a person.
            sources: &["https://www.gazzettaufficiale.it/atto/serie_generale/caricaArticolo?art.progressivo=0&art.idArticolo=1&art.versione=1&art.codiceRedazionale=097A2438&art.dataPubblicazioneGazzetta=1997-04-02&art.idGruppo=0&art.idSottoArticolo1=10&art.idSottoArticolo=1&art.flagTipoArticolo=1"],
            layouts: &[run(&[digits(11)]), run(&[mixed(13)])],
            check: partita_iva,
            words: &[word("partita IVA"), word("P.IVA"), word("PIVA")],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// Where two people would have the same code, letters take the place of digits,
/// from the right: `L` for 0 up to `V` for 9.
fn codice_fiscale(s: &[u8]) -> Verdict {
    /// What `0` to `9`, then `A` to `Z`, count for in an odd place.
    const ODD: [u32; 36] = [
        1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3,
        6, 8, 12, 14, 16, 10, 22, 25, 24, 23,
    ];
    let fits = s.iter().enumerate().all(|(i, b)| match i {
        8 => b"ABCDEHLMPRST".contains(b),
        6 | 7 | 9 | 10 | 12..=14 => b.is_ascii_digit() || b"LMNPQRSTUV".contains(b),
        _ => b.is_ascii_uppercase(),
    });
    if !fits {
        return Verdict::No;
    }
    let sum: u32 = s[..15]
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let (place, value) = match b {
                b'0'..=b'9' => (b - b'0', b - b'0'),
                _ => (b - b'A' + 10, b - b'A'),
            };
            if i % 2 == 0 {
                ODD[usize::from(place)]
            } else {
                u32::from(value)
            }
        })
        .sum();
    valid_if(sum % 26 == u32::from(s[15] - b'A'))
}

fn partita_iva(s: &[u8]) -> Verdict {
    let digits = s.strip_prefix(b"IT").unwrap_or(s);
    valid_if(digits.len() == 11 && luhn(digits))
}
