//! Ukraine. Sources: order 822 of the Ministry of Finance (RNOKPP), kmu.gov.ua
//! and ICAO 9303 (UNZR).

use super::super::check::{number, real_date, weighted_sum};
use super::super::Country;
use super::{
    acronym, digits, format_only, run, split, word, Class, KindSpec, Pack, SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "ua",
    country: Some(Country(*b"UA")),
    kinds: &[
        KindSpec {
            kind: "pii_ua_unzr",
            class: Class::Strong,
            sources: &["https://www.kmu.gov.ua/news/unikalnyi-nomer-zapysu-v-ieddr-shcho-tse-ta-de-shukaty"],
            layouts: &[split("- ", &[digits(8), digits(5)]), run(&[digits(13)])],
            check: unzr,
            words: &[
                word("УНЗР"),
                word("унікальний номер запису"),
                word("унікального номера запису"),
                word("унікальним номером запису"),
                word("ID-картка"),
                word("ID-картки"),
                word("ID-картку"),
                word("ID-картці"),
                word("запис у реєстрі"),
                word("запису в реєстрі"),
                word("ЄДДР"),
                word("UNZR"),
            ],
            shared: &[SharedWords::NationalId],
            self_labelled: false,
            shadows_card: true,
            samples: &[],
        },
        KindSpec {
            kind: "pii_ua_rnokpp",
            // No rule for the check digit is published, and one day of birth may have
            // several numbers in the first five digits: its own word is what it goes by.
            class: Class::StrictFormat,
            sources: &["https://zakon.rada.gov.ua/laws/show/z1306-17", "https://www.oecd.org/content/dam/oecd/en/topics/policy-issue-focus/aeoi/ukraine-tin.pdf"],
            layouts: &[run(&[digits(10)])],
            check: format_only,
            words: &[
                word("РНОКПП"),
                word("ІПН"),
                word("ІНН"),
                word("ИНН"),
                word("ідентифікаційний код"),
                word("ідентифікаційного коду"),
                word("ідентифікаційний номер"),
                word("ідентифікаційного номера"),
                word("податковий номер"),
                word("податкового номера"),
                word("податковим номером"),
                word("ідентифікаційним кодом"),
                word("ідентифікаційним номером"),
                word("податковий код"),
                word("податкового коду"),
                word("код платника податків"),
                word("идентификационный код"),
                word("идентификационный номер"),
                word("налоговый номер"),
                word("Ukrainian tax number"),
                word("Ukrainian tax ID"),
                word("Ukrainian tax code"),
                word("реєстраційний номер облікової картки"),
                word("RNOKPP"),
                acronym("IPN"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_ua_edrpou",
            class: Class::Organisation,
            // There is a check digit, and no rule for it is published here.
            sources: &["https://www.oecd.org/content/dam/oecd/en/topics/policy-issue-focus/aeoi/ukraine-tin.pdf"],
            layouts: &[run(&[digits(8)])],
            check: format_only,
            words: &[
                word("ЄДРПОУ"),
                word("код ЄДРПОУ"),
                word("коду ЄДРПОУ"),
                word("EDRPOU"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// A day of birth, a number for that day and a check digit. A real day with the
/// wrong digit is still worth recording beside its word.
fn unzr(s: &[u8]) -> Verdict {
    const WEIGHTS: [u32; 12] = [7, 3, 1, 7, 3, 1, 7, 3, 1, 7, 3, 1];
    let part = |from: usize, to: usize| number(&s[from..to]).unwrap_or(0);
    let year = part(0, 4);
    if !(1900..2100).contains(&year) || !real_date(year, part(4, 6), part(6, 8)) || part(8, 12) == 0
    {
        return Verdict::No;
    }
    let check = u32::from(s[12] - b'0');
    match weighted_sum(&s[..12], &WEIGHTS) {
        Some(sum) if sum % 10 == check => Verdict::Valid,
        _ => Verdict::Weak,
    }
}
