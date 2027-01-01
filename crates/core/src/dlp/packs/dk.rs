//! Denmark. Sources: the CPR office (a number since 2007 may fail the old check
//! digit, so only the date is looked at), the Danish Business Authority (CVR).

use super::super::check::{number, real_date, weighted_sum};
use super::super::Country;
use super::{
    acronym, digits, mixed, run, split, valid_if, word, Class, KindSpec, Pack, SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "dk",
    country: Some(Country(*b"DK")),
    kinds: &[
        KindSpec {
            kind: "pii_dk_cpr",
            class: Class::StrictFormat,
            sources: &["https://www.cpr.dk/cpr-systemet/personnumre-uden-kontrolciffer-modulus-11-kontrol", "https://www.cpr.dk/cpr-systemet/opbygning-af-cpr-nummeret"],
            layouts: &[split("- ", &[digits(6), digits(4)]), run(&[digits(10)])],
            check: cpr,
            words: &[
                word("CPR"),
                word("CPR-nummer"),
                word("CPR-nr"),
                word("CPR-nummeret"),
                word("personnummer"),
                word("personnummeret"),
                word("personnr"),
                word("Danish personal number"),
                word("Danish ID number"),
                word("Danish national ID"),
            ],
            shared: &[SharedWords::NationalId],
            self_labelled: false,
            shadows_card: false,
            samples: &["0101111113", "0101111114"],
        },
        KindSpec {
            kind: "pii_dk_cvr",
            class: Class::Organisation,
            sources: &["https://web.archive.org/web/20160410033847/https://erhvervsstyrelsen.dk/modulus-11-kontrol"],
            layouts: &[run(&[digits(8)]), run(&[mixed(10)])],
            check: cvr,
            words: &[
                acronym("CVR"),
                word("CVR-nr"),
                word("CVR-nummer"),
                word("SE-nummer"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

fn cpr(s: &[u8]) -> Verdict {
    let part = |from: usize| number(&s[from..from + 2]).unwrap_or(0);
    valid_if(real_date(part(4), part(2), part(0)))
}

fn cvr(s: &[u8]) -> Verdict {
    let digits = s.strip_prefix(b"DK").unwrap_or(s);
    let sum = weighted_sum(digits, &[2, 7, 6, 5, 4, 3, 2, 1]);
    valid_if(sum.is_some_and(|sum| sum.is_multiple_of(11)))
}
