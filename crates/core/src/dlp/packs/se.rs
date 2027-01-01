//! Sweden. Source: Skatteverket, SKV 704 (personnummer) and SKV 707
//! (samordningsnummer).

use super::super::check::{luhn, number, real_date};
use super::super::Country;
use super::{
    digits, mixed, run, split, valid_if, word, Class, KindSpec, Pack, SharedWords, Verdict,
};

pub static PACK: Pack = Pack {
    id: "se",
    country: Some(Country(*b"SE")),
    kinds: &[
        KindSpec {
            kind: "pii_se_personnummer",
            class: Class::Strong,
            sources: &["https://www.skatteverket.se/privat/folkbokforing/personnummer", "https://taxation-customs.ec.europa.eu/document/download/d416448b-e055-472d-b0e0-4ffc07a7a407_en?v=1739664000066"],
            layouts: &[
                split("-+", &[digits(6), digits(4)]),
                run(&[digits(10)]),
                split("-", &[digits(8), digits(4)]),
                run(&[digits(12)]),
            ],
            check: personnummer,
            words: &[
                word("personnummer"),
                word("personnumret"),
                word("personnr"),
                word("pers.nr"),
                word("pnr"),
                word("samordningsnummer"),
                word("samordningsnumret"),
                word("Swedish personal identity number"),
                word("Swedish personal number"),
                word("Swedish ID number"),
            ],
            shared: &[SharedWords::NationalId],
            self_labelled: false,
            shadows_card: false,
            samples: &["6408233234", "6408833231"],
        },
        // The VAT number of somebody who trades alone has their own number in it.
        KindSpec {
            kind: "pii_se_personnummer",
            class: Class::Strong,
            sources: &["https://www.skatteverket.se/servicelankar/otherlanguages/englishengelska/businessesandemployers/startingandrunningaswedishbusiness/vat/purchasinggoodsandservices/purchasesfromothereucountries/purchasingservicesfromothereucountries.4.70685bee19c85dd5dd0234a.html"],
            layouts: &[run(&[mixed(14)])],
            check: vat_of_a_person,
            words: &[
                word("momsregistreringsnummer"),
                word("momsnummer"),
                word("VAT-nummer"),
            ],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
        KindSpec {
            kind: "pii_se_orgnr",
            class: Class::Organisation,
            // The last digit is for control, and no rule for it is published here.
            sources: &["https://www.riksdagen.se/sv/dokument-och-lagar/dokument/svensk-forfattningssamling/lag-1974174-om-identitetsbeteckning-for_sfs-1974-174/", "https://www.skatteverket.se/download/18.7eada0316ed67d728240c9/1708607929567/Pisa_faltlista_v2_0.pdf"],
            layouts: &[split("-", &[digits(6), digits(4)]), run(&[digits(10)])],
            check: orgnr,
            words: &[word("organisationsnummer"), word("organisationsnumret"), word("org.nr"), word("orgnr")],
            shared: &[SharedWords::CompanyId],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        },
    ],
};

/// Twelve digits are ten with the century in front, which the check digit does
/// not cover. Sixty is added to the day of who is not on the register.
fn personnummer(s: &[u8]) -> Verdict {
    let (century, ten) = s.split_at(s.len() - 10);
    let part = |from: usize| number(&ten[from..from + 2]).unwrap_or(0);
    let day = part(4);
    let day = if day > 60 { day - 60 } else { day };
    valid_if(
        matches!(century, b"" | b"18" | b"19" | b"20")
            && real_date(part(0), part(2), day)
            && luhn(ten),
    )
}

fn vat_of_a_person(s: &[u8]) -> Verdict {
    match s.strip_prefix(b"SE").and_then(|s| s.strip_suffix(b"01")) {
        Some(ten) if ten.iter().all(u8::is_ascii_digit) => personnummer(ten),
        _ => Verdict::No,
    }
}

/// The third digit is two or more, which no month of a birthday has.
fn orgnr(s: &[u8]) -> Verdict {
    valid_if(s[2] >= b'2')
}
