//! The United States. Sources: SSA POMS RM 10201.035 (SSN), IRS publication 1915
//! (ITIN), the IRS list of EIN prefixes, CMS (NPI).

use super::super::check::{luhn, number};
use super::super::Country;
use super::{
    acronym, digits, run, split, valid_if, word, Class, KindSpec, Pack, SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "us",
    country: Some(Country(*b"US")),
    kinds: &[
        KindSpec {
            kind: "pii_us_ssn",
            class: Class::StrictFormat,
            sources: &["https://secure.ssa.gov/poms.nsf/lnx/0110201035"],
            layouts: &[
                split("- ", &[digits(3), digits(2), digits(4)]),
                run(&[digits(9)]),
            ],
            check: ssn,
            words: &[
                word("SSN"),
                word("social security number"),
                word("social security"),
                word("soc sec"),
                word("SS number"),
                word("SS no"),
                word("seguro social"),
                acronym("SOCIAL"),
            ],
            // The IRS calls it a TIN as well.
            shared: &[SharedWords::SocialSecurity, SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_us_itin",
            class: Class::StrictFormat,
            sources: &["https://www.irs.gov/pub/irs-pdf/p1915.pdf"],
            layouts: &[
                split("- ", &[digits(3), digits(2), digits(4)]),
                run(&[digits(9)]),
            ],
            check: itin,
            words: &[
                word("ITIN"),
                word("individual taxpayer identification number"),
                word("taxpayer identification number"),
            ],
            shared: &[SharedWords::TaxId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_us_ein",
            class: Class::Organisation,
            sources: &["https://www.irs.gov/businesses/small-businesses-self-employed/how-eins-are-assigned-and-valid-ein-prefixes"],
            layouts: &[split("-", &[digits(2), digits(7)]), run(&[digits(9)])],
            check: ein,
            words: &[
                acronym("EIN"),
                acronym("FEIN"),
                word("employer identification number"),
                word("federal tax id"),
                word("federal employer identification number"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_us_npi",
            class: Class::Organisation,
            sources: &["https://www.cms.gov/regulations-and-guidance/administrative-simplification/nationalprovidentstand/downloads/npicheckdigit.pdf"],
            layouts: &[run(&[digits(10)])],
            check: npi,
            words: &[
                acronym("NPI"),
                word("national provider identifier"),
                word("provider id"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &["1234567893"],
        },
    ],
};

fn ssn(s: &[u8]) -> Verdict {
    let area = &s[..3];
    valid_if(
        area != b"000" && area != b"666" && s[0] != b'9' && &s[3..5] != b"00" && &s[5..] != b"0000",
    )
}

/// The fourth and fifth digits are of the ranges the IRS gives out.
fn itin(s: &[u8]) -> Verdict {
    let group = number(&s[3..5]);
    valid_if(s[0] == b'9' && matches!(group, Some(50..=65 | 70..=88 | 90..=92 | 94..=99)))
}

/// The first two digits name the campus that gave the number out.
fn ein(s: &[u8]) -> Verdict {
    valid_if(matches!(
        number(&s[..2]),
        Some(1..=6 | 10..=16 | 20..=27 | 30..=48 | 50..=68 | 71..=77 | 80..=88 | 90..=95 | 98..=99)
    ))
}

/// Luhn over the number with the prefix of health cards, 80840, before it.
fn npi(s: &[u8]) -> Verdict {
    valid_if(matches!(s[0], b'1' | b'2') && luhn(&[b"80840", s].concat()))
}
