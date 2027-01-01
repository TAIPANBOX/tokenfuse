use super::super::context::{Word, WordBook, Words};
use super::super::engine::Scanner;
use super::super::lex::Layout;
use super::super::{mask_json, scan_json};
use super::super::{Action, DlpMode, Finding, Level};
use super::{Chars, Class, KindSpec, Pack, Verdict, ALL};

/// One spec: numbers that are right, published or made up by the rule, and one
/// that is of the right length and wrong. In the order of the packs.
struct Case {
    kind: &'static str,
    right: &'static [&'static str],
    wrong: &'static str,
}

const fn case(kind: &'static str, right: &'static [&'static str], wrong: &'static str) -> Case {
    Case { kind, right, wrong }
}

const CASES: &[Case] = &[
    case("pii_ua_unzr", &["1990010152682"], "1990130152682"),
    case("pii_ua_rnokpp", &["3591636096"], "359163609"),
    case("pii_ua_edrpou", &["12345678"], "1234567"),
    case("pii_de_steuer_id", &["86095742719"], "86095742718"),
    case("pii_de_kvnr", &["A000500015", "C000500021"], "C000500029"),
    case("pii_de_kvnr", &["a000500015"], "c000500029"),
    case("pii_us_ssn", &["536904399"], "666123456"),
    case("pii_us_itin", &["912701234"], "912691234"),
    case("pii_us_ein", &["123456789"], "073456789"),
    case("pii_us_npi", &["1234567893"], "1234567894"),
    case("pii_gb_nhs", &["9434765919", "9434765870"], "9434765918"),
    case("pii_gb_nino", &["AB123456C"], "QQ123456A"),
    case("pii_gb_nino", &["ab123456c"], "qq123456a"),
    case(
        "pii_ch_ahv",
        &["7569217076985", "7561234567897"],
        "7569217076984",
    ),
    case("pii_ch_uid", &["CHE109322551"], "CHE109322552"),
    case("pii_nl_bsn", &["174559434", "12345672"], "174559435"),
    case("pii_nl_bsn", &["174559434B01"], "174559435B01"),
    case("pii_nl_btw", &["NL123456789B01"], "NL123456789C01"),
    case("pii_nl_kvk", &["12345678"], "1234567"),
    case(
        "pii_ie_ppsn",
        &["1234567T", "1234567TW", "1234567FA", "1234577IA"],
        "1234567U",
    ),
    case("pii_ie_ppsn", &["1234567t", "1234567fa"], "1234567u"),
    case(
        "pii_ie_vat",
        &["1234567WH", "IE1234567T", "IE1234567FA", "IE1Z23456A"],
        "IE12345678",
    ),
    case(
        "pii_fr_nir",
        &["151024610204325", "253072B07300470", "253072A07300443"],
        "151024610204326",
    ),
    case(
        "pii_fr_nir",
        &["1510246102043", "253072B073004"],
        "3510246102043",
    ),
    case("pii_fr_spi", &["3023217600053"], "3023217600054"),
    case(
        "pii_fr_siret",
        &["73282932000074", "35600000000001"],
        "73282932000075",
    ),
    case("pii_fr_siren", &["732829320"], "732829321"),
    case("pii_es_dni", &["00054237A", "M2812345C"], "00054237B"),
    case("pii_es_dni", &["00054237a", "m2812345c"], "00054237b"),
    case("pii_es_nie", &["X1234567L", "Z1234567R"], "X1234567M"),
    case("pii_es_nie", &["X01234567L"], "Y01234567L"),
    case("pii_es_naf", &["281234567840"], "28123456784"),
    case("pii_es_nif", &["J99216582"], "J9921658Z"),
    case(
        "pii_it_cf",
        &["DMLPRY77D15H501F", "RCCMNL83S18D969H"],
        "DMLPRY77D15H501G",
    ),
    case("pii_it_cf", &["dmlpry77d15h501f"], "dmlpry77d15h501g"),
    case("pii_it_cf", &["00743110157"], "00743110158"),
    case(
        "pii_it_piva",
        &["00743110157", "IT00743110157"],
        "00743110158",
    ),
    case("pii_dk_cpr", &["0101111113", "0101111114"], "3202111113"),
    case(
        "pii_dk_cvr",
        &["13585628", "13748136", "DK13585628"],
        "13585629",
    ),
    case(
        "pii_se_personnummer",
        &["6408233234", "6408833231", "196408233234"],
        "6408233235",
    ),
    case("pii_se_personnummer", &["SE640823323401"], "SE640823323501"),
    case("pii_se_orgnr", &["5567037485"], "5517037485"),
    // The last one is made up: with it no two weights can change places.
    case(
        "pii_no_fnr",
        &["02013299997", "30108299920", "10105012468"],
        "02013299998",
    ),
    case("pii_no_orgnr", &["923609016"], "923609017"),
];

/// Every spec with its pack and its case.
fn specs() -> Vec<(&'static Pack, &'static KindSpec, &'static Case)> {
    let specs: Vec<_> = ALL
        .iter()
        .flat_map(|pack| pack.kinds.iter().map(|spec| (*pack, spec)))
        .collect();
    let kinds: Vec<_> = specs.iter().map(|(_, spec)| spec.kind).collect();
    let cases: Vec<_> = CASES.iter().map(|case| case.kind).collect();
    assert_eq!(kinds, cases, "one case for each spec, in the same order");
    specs
        .into_iter()
        .zip(CASES)
        .map(|((pack, spec), case)| (pack, spec, case))
        .collect()
}

/// One pack and nothing else.
fn alone(pack: &'static Pack) -> Scanner {
    Scanner::new(DlpMode::Off, &[(pack, DlpMode::Block)])
}

fn everything() -> Scanner {
    let packs: Vec<_> = ALL.iter().map(|pack| (*pack, DlpMode::Block)).collect();
    Scanner::new(DlpMode::Block, &packs)
}

fn scan(scanner: &Scanner, text: &str) -> Vec<Finding> {
    scanner.scan(text)
}

fn words_of(spec: &KindSpec) -> Vec<Word<'static>> {
    let shared = spec.shared.iter().flat_map(|group| group.words());
    spec.words.iter().chain(shared).copied().collect()
}

fn with_a_word(class: Class) -> Level {
    match class {
        Class::FormatOnly | Class::Organisation => Level::Medium,
        _ => Level::High,
    }
}

/// `compact` as `layout` writes it, once for each separator, or nothing when it
/// is not of that layout.
fn written(compact: &str, layout: &Layout) -> Vec<String> {
    let mut groups = Vec::new();
    let mut rest = compact;
    for group in layout.groups {
        let Some((run, after)) = rest.split_at_checked(usize::from(group.len)) else {
            return Vec::new();
        };
        let fits = run.bytes().all(|b| match group.chars {
            Chars::Digits => b.is_ascii_digit(),
            Chars::Upper => b.is_ascii_uppercase(),
            Chars::UpperOrDigit => b.is_ascii_uppercase() || b.is_ascii_digit(),
            Chars::AnyCase => b.is_ascii_alphanumeric(),
        });
        if !fits {
            return Vec::new();
        }
        groups.push(run);
        rest = after;
    }
    if !rest.is_empty() {
        return Vec::new();
    }
    match layout.seps {
        "" => vec![groups.concat()],
        seps => seps.chars().map(|s| groups.join(&s.to_string())).collect(),
    }
}

/// The same numbers every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn digits(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| char::from(b'0' + self.below(10) as u8))
            .collect()
    }

    /// Something of the length and the characters of `layout`, compact.
    fn like(&mut self, layout: &Layout) -> String {
        let mut out = String::new();
        for group in layout.groups {
            for _ in 0..group.len {
                let letter = match group.chars {
                    Chars::Digits => false,
                    Chars::Upper => true,
                    Chars::UpperOrDigit | Chars::AnyCase => self.below(3) == 0,
                };
                let a = match group.chars {
                    Chars::AnyCase => b'a',
                    _ => b'A',
                };
                let c = match letter {
                    true => a + self.below(26) as u8,
                    false => b'0' + self.below(10) as u8,
                };
                out.push(char::from(c));
            }
        }
        out
    }
}

#[test]
fn every_right_example_is_found_with_every_word_of_its_kind() {
    for (pack, spec, case) in specs() {
        let scanner = alone(pack);
        for word in words_of(spec) {
            let own = spec.words.contains(&word);
            let level = match own {
                true => with_a_word(spec.class),
                false => Level::Medium,
            };
            for number in case.right {
                for text in [
                    format!("{}: {number}", word.text),
                    format!("{number} ({})", word.text),
                ] {
                    let found = scan(&scanner, &text);
                    assert_eq!(found.len(), 1, "{text}: {found:?}");
                    assert_eq!(found[0].kind, spec.kind, "{text}");
                    assert_eq!(found[0].level, level, "{text}");
                    assert_eq!(&text[found[0].start..found[0].end], *number);
                    assert_eq!(found[0].country, pack.country);
                }
            }
        }
    }
}

#[test]
fn a_wrong_number_is_not_found_beside_its_word() {
    for (pack, spec, case) in specs() {
        let text = format!("{}: {}", spec.words[0].text, case.wrong);
        let found = scan(&alone(pack), &text);
        assert!(
            found.iter().all(|f| f.kind != spec.kind),
            "{text}: {found:?}"
        );
    }
}

#[test]
fn an_ordinary_number_beside_the_word_is_not_found() {
    for (pack, spec, _) in specs() {
        for number in ["42", "2026", "12345", "1.234,56", "30.12.2026", "100000"] {
            let text = format!("{}: {number}", spec.words[0].text);
            assert_eq!(scan(&alone(pack), &text), [], "{text}");
        }
    }
}

#[test]
fn a_number_without_a_word_has_the_level_of_its_class() {
    for (pack, spec, case) in specs() {
        for number in case.right {
            let found = scan(&alone(pack), &format!("see {number} there"));
            let level = found.first().map(|f| f.level);
            let expected = match spec.class {
                _ if spec.self_labelled => Some(with_a_word(spec.class)),
                Class::Strong => Some(Level::Medium),
                _ => None,
            };
            assert_eq!(level, expected, "{} {number}: {found:?}", spec.kind);
        }
    }
}

/// The texts are made from the layouts themselves, so that a layout nobody has
/// an example for fails too.
#[test]
fn every_way_to_write_a_number_is_one_finding() {
    for (pack, spec, case) in specs() {
        for layout in spec.layouts {
            let ways: Vec<String> = case
                .right
                .iter()
                .flat_map(|number| written(number, layout))
                .collect();
            assert!(!ways.is_empty(), "{}: no example for {layout:?}", spec.kind);
            for way in ways {
                let text = format!("{}: {way}, 12 pcs", spec.words[0].text);
                let found = scan(&alone(pack), &text);
                assert_eq!(found.len(), 1, "{text}: {found:?}");
                assert_eq!(found[0].kind, spec.kind, "{text}");
                assert_eq!(&text[found[0].start..found[0].end], way);
            }
        }
    }
}

#[test]
fn every_word_can_be_found_in_a_text() {
    for (_, spec, _) in specs() {
        for word in words_of(spec) {
            let mut book = WordBook::default();
            book.add(word, 7);
            let text = format!("x: {} 1", word.text);
            let found = Words::new(&text).all(&book);
            assert_eq!(found.len(), 1, "{:?} of {}", word.text, spec.kind);
        }
    }
}

#[test]
fn every_kind_has_the_name_of_its_pack_its_sources_and_valid_samples() {
    for (pack, spec, _) in specs() {
        assert!(spec.kind.starts_with(&format!("pii_{}_", pack.id)));
        assert_eq!(
            pack.country.map(|c| c.as_str().to_lowercase()).as_deref(),
            Some(pack.id)
        );
        assert!(!spec.sources.is_empty(), "{} has no source", spec.kind);
        for source in spec.sources {
            assert!(source.starts_with("https://"), "{source}");
        }
        for sample in spec.samples {
            assert_eq!((spec.check)(sample.as_bytes()), Verdict::Valid, "{sample}");
        }
    }
}

/// Which numbers are of a company and which need no word is said here once more,
/// so that neither changes unseen.
#[test]
fn the_kinds_of_companies_and_those_that_name_themselves_are_these() {
    let named = |test: fn(&KindSpec) -> bool| -> Vec<&str> {
        specs()
            .into_iter()
            .filter(|(_, spec, _)| test(spec))
            .map(|(_, spec, _)| spec.kind)
            .collect()
    };
    assert_eq!(
        named(|spec| spec.class == Class::Organisation),
        [
            "pii_ua_edrpou",
            "pii_us_ein",
            "pii_us_npi",
            "pii_ch_uid",
            "pii_nl_btw",
            "pii_nl_kvk",
            "pii_ie_vat",
            "pii_fr_siret",
            "pii_fr_siren",
            "pii_es_nif",
            "pii_it_piva",
            "pii_dk_cvr",
            "pii_se_orgnr",
            "pii_no_orgnr"
        ]
    );
    assert_eq!(
        named(|spec| spec.self_labelled),
        ["pii_ch_uid", "pii_nl_btw"]
    );
}

#[test]
fn organisation_numbers_never_rise_above_medium() {
    for (_, spec, case) in specs() {
        if spec.class != Class::Organisation {
            continue;
        }
        for number in case.right {
            let text = format!("{}: {number}", spec.words[0].text);
            for finding in scan(&everything(), &text) {
                assert_eq!(finding.level, Level::Medium, "{text}: {finding:?}");
                assert_eq!(finding.action(DlpMode::Block), Action::Record);
            }
        }
    }
}

fn kinds(text: &str) -> Vec<(String, Level)> {
    scan(&everything(), text)
        .into_iter()
        .map(|f| (f.kind.to_string(), f.level))
        .collect()
}

fn one(kind: &str, level: Level) -> Vec<(String, Level)> {
    vec![(kind.to_string(), level)]
}

#[test]
fn unzr_with_a_wrong_check_and_its_word_is_medium() {
    assert_eq!(
        kinds("UNZR 19900101-52682"),
        one("pii_ua_unzr", Level::High)
    );
    assert_eq!(
        kinds("UNZR 19900101-52683"),
        one("pii_ua_unzr", Level::Medium)
    );
    assert_eq!(kinds("see 19900101-52683"), []);
    assert_eq!(kinds("UNZR 19900101-00004"), []);
}

#[test]
fn unzr_and_ahv_are_never_a_card() {
    let mut random = Random(11);
    let mut luhn = 0;
    while luhn < 50 {
        let body = format!("756{}", random.digits(9));
        let number = ('0'..='9')
            .map(|c| format!("{body}{c}"))
            .find(|n| super::super::check::ean13(n.as_bytes()))
            .unwrap();
        luhn += u32::from(super::super::check::luhn(number.as_bytes()));
        assert_eq!(kinds(&format!("order {number}")), [], "{number}");
        assert_eq!(
            kinds(&format!("AHV {number}, card")),
            one("pii_ch_ahv", Level::High)
        );
    }
    let mut luhn = 0;
    while luhn < 50 {
        let body = format!("19900101{}", random.digits(4));
        for number in ('0'..='9').map(|c| format!("{body}{c}")) {
            let unzr = kinds(&format!("УНЗР {number}")) == one("pii_ua_unzr", Level::High);
            if unzr && super::super::check::luhn(number.as_bytes()) {
                luhn += 1;
                assert_eq!(
                    kinds(&format!("card {number}")),
                    one("pii_ua_unzr", Level::Medium)
                );
            }
        }
    }
}

#[test]
fn steuer_id_rejects_three_equal_digits_in_a_row() {
    assert_eq!(
        kinds("Steuer-ID 11213456783"),
        one("pii_de_steuer_id", Level::High)
    );
    assert_eq!(kinds("Steuer-ID 11123456786"), []);
    // The number ELSTER tests with begins with a zero, which no real one does.
    assert_eq!(kinds("Steuer-ID 02476291358"), []);
}

#[test]
fn ssn_rejects_000_666_and_9xx() {
    for number in [
        "000-12-3456",
        "666-12-3456",
        "900-12-3456",
        "123-00-4567",
        "123-45-0000",
    ] {
        assert_eq!(kinds(&format!("SSN {number}")), [], "{number}");
    }
}

#[test]
fn itin_is_its_own_kind() {
    assert_eq!(kinds("ITIN 912-70-1234"), one("pii_us_itin", Level::High));
    assert_eq!(kinds("SSN 912-70-1234"), []);
    for (group, given) in [
        (49, false),
        (50, true),
        (65, true),
        (66, false),
        (69, false),
        (88, true),
        (89, false),
        (93, false),
        (99, true),
    ] {
        let found = kinds(&format!("ITIN 912-{group}-1234"));
        assert_eq!(found.len(), usize::from(given), "{group}");
    }
}

#[test]
fn nino_rejects_the_hmrc_example() {
    assert_eq!(kinds("NI number QQ 12 34 56 A"), []);
    assert_eq!(kinds("NI number GB 12 34 56 A"), []);
    assert_eq!(kinds("NI number QA 12 34 56 A"), []);
    assert_eq!(kinds("NI number AB 12 34 56 E"), []);
    assert_eq!(
        kinds("NI number AB 12 34 56 A"),
        one("pii_gb_nino", Level::High)
    );
}

#[test]
fn ppsn_with_h_is_a_company_number() {
    assert_eq!(kinds("PPS number 1234567WH"), []);
    assert_eq!(
        kinds("VAT number 1234567WH"),
        one("pii_ie_vat", Level::Medium)
    );
}

#[test]
fn nir_does_not_check_the_month() {
    // The month is 99: the key differs from that of February by chance alone.
    assert_eq!(kinds("NIR 151994610204325"), one("pii_fr_nir", Level::High));
}

#[test]
fn siret_of_la_poste_passes_without_luhn() {
    assert_eq!(
        kinds("SIRET 35600000000001"),
        one("pii_fr_siret", Level::Medium)
    );
    assert_eq!(kinds("SIRET 35600000100001"), []);
}

#[test]
fn old_nie_is_format_only() {
    assert_eq!(kinds("NIE X01234567L"), one("pii_es_nie", Level::Medium));
    assert_eq!(kinds("NIE X1234567L"), one("pii_es_nie", Level::High));
}

#[test]
fn codice_fiscale_accepts_omocodia_letters() {
    assert_eq!(
        kinds("codice fiscale DMLPRY77D15H50MX"),
        one("pii_it_cf", Level::High)
    );
    assert_eq!(kinds("codice fiscale DMLPRY77D15H50MA"), []);
    assert_eq!(kinds("codice fiscale DMLPRY77D15H50AX"), []);
}

#[test]
fn cpr_without_a_check_digit_is_accepted() {
    for number in ["010111-1113", "010111-1114"] {
        assert_eq!(
            kinds(&format!("CPR-nummer {number}")),
            one("pii_dk_cpr", Level::High)
        );
    }
}

#[test]
fn the_day_of_a_coordination_number_has_sixty_or_forty_added() {
    assert_eq!(
        kinds("samordningsnummer 640883-3231"),
        one("pii_se_personnummer", Level::High)
    );
    assert_eq!(
        kinds("D-nummer 55089010097"),
        one("pii_no_fnr", Level::High)
    );
}

#[test]
fn personnummer_reads_the_plus_separator() {
    assert_eq!(
        kinds("samordningsnummer 640823+3234"),
        one("pii_se_personnummer", Level::High)
    );
}

#[test]
fn fnr_accepts_the_2032_rule() {
    assert_eq!(
        kinds("fødselsnummer 15089010001"),
        one("pii_no_fnr", Level::High)
    );
}

#[test]
fn a_shared_word_with_two_fitting_formats_is_a_national_id() {
    // A birthday that both Denmark and Sweden read, Luhn passed.
    let both = (0..10)
        .map(|c| format!("101010100{c}"))
        .find(|n| super::super::check::luhn(n.as_bytes()))
        .unwrap();
    assert_eq!(
        kinds(&format!("personnummer {both}")),
        one("pii_national_id", Level::High)
    );
    assert_eq!(
        kinds(&format!("CPR-nummer {both}")),
        one("pii_dk_cpr", Level::High)
    );
}

/// A number of a person that the authority writes about in so many words.
#[test]
fn a_number_as_its_authority_writes_of_it_is_found() {
    for (text, kind, level) in [
        (
            "omzetbelastingnummer 174559434B01",
            "pii_nl_bsn",
            Level::High,
        ),
        ("Mijn bsn is 174559434", "pii_nl_bsn", Level::High),
        ("Uw bsn-nummer: 174559434", "pii_nl_bsn", Level::High),
        (
            "momsregistreringsnummer SE640823323401",
            "pii_se_personnummer",
            Level::High,
        ),
        (
            "Invoice from SE640823323401",
            "pii_se_personnummer",
            Level::Medium,
        ),
        (
            "num\u{E9}ro de s\u{E9}curit\u{E9} sociale 1510246102043",
            "pii_fr_nir",
            Level::Medium,
        ),
        ("personnummeret 010111-1113", "pii_dk_cpr", Level::High),
        (
            "personnumret 640823-3234",
            "pii_se_personnummer",
            Level::High,
        ),
        (
            "samordningsnumret 640883-3231",
            "pii_se_personnummer",
            Level::High,
        ),
        (
            "f\u{F8}dselsnummeret 02013299997",
            "pii_no_fnr",
            Level::High,
        ),
        ("NI no: AB123456C", "pii_gb_nino", Level::High),
        ("codice fiscale 00743110157", "pii_it_cf", Level::Medium),
    ] {
        assert_eq!(kinds(text), one(kind, level), "{text}");
    }
    // Every country has a TIN: this one is some number of a person, to be looked at.
    let us = ALL.iter().find(|pack| pack.id == "us").unwrap();
    for text in [
        "TIN 536-90-4399",
        "Taxpayer identification number: 536904399",
    ] {
        let found = alone(us).scan(text);
        assert_eq!(found.len(), 1, "{text}");
        assert_eq!(
            (found[0].kind.as_str(), found[0].level),
            ("pii_us_ssn", Level::Medium)
        );
        assert_eq!(found[0].action(DlpMode::Block), Action::Record);
    }
}

#[test]
fn a_child_in_spanish_is_no_national_insurance() {
    for text in [
        "El ni\u{F1}o AB123456C",
        "EL NI\u{D1}O AB123456C",
        "ni\u{F1}o: AB123456C",
    ] {
        assert_eq!(kinds(text), [], "{text}");
    }
}

/// A word that several countries use says which one by the number beside it, and
/// "a number of a person" where it cannot.
/// A form in one line: the name of the next field stands nearer to a number than its
/// own does, and a company's number is still not hidden.
#[test]
fn a_person_beside_the_number_of_a_company_is_still_found() {
    let person = |kind: &str| (kind.to_string(), Level::High);
    let firm = |kind: &str| (kind.to_string(), Level::Medium);
    for (text, expected) in [
        (
            "SSN: 536904399 EIN: 12-3456789",
            vec![person("pii_us_ssn"), firm("pii_us_ein")],
        ),
        (
            "SSN 536904399 EIN 12-3456789",
            vec![person("pii_us_ssn"), firm("pii_us_ein")],
        ),
        ("536-90-4399 SSN:", vec![person("pii_us_ssn")]),
        (
            r#""ssn":"536904399","ein":"12-3456789""#,
            vec![person("pii_us_ssn"), firm("pii_us_ein")],
        ),
        (
            "BSN: 12345672 KVK: 87654321",
            vec![person("pii_nl_bsn"), firm("pii_nl_kvk")],
        ),
        (
            "BSN: 12345672 KVK-nummer: 87654321",
            vec![person("pii_nl_bsn"), firm("pii_nl_kvk")],
        ),
    ] {
        assert_eq!(kinds(text), expected, "{text}");
    }
    let document = r#"{"ssn":"536904399","ein":"12-3456789"}"#;
    assert_eq!(
        mask_json(document, false, &everything()).unwrap(),
        r#"{"ssn":"[REDACTED:pii_us_ssn]","ein":"12-3456789"}"#
    );
}

#[test]
fn a_word_of_several_countries_goes_by_the_number() {
    for (text, kind) in [
        ("personnummer 010111-1113", "pii_dk_cpr"),
        ("personnummer 640823-3234", "pii_se_personnummer"),
        ("personnummer 02013299997", "pii_no_fnr"),
        ("Versichertennummer A000500015", "pii_de_kvnr"),
        ("Versichertennummer 756.1234.5678.97", "pii_ch_ahv"),
    ] {
        assert_eq!(kinds(text), one(kind, Level::High), "{text}");
    }
    assert_eq!(
        kinds("orgnr 556703-7485"),
        one("pii_se_orgnr", Level::Medium)
    );
    assert_eq!(kinds("orgnr 923609016"), one("pii_no_orgnr", Level::Medium));
    // Every other BSN could be an SSN as well: the word settles it.
    for (word, kind) in [("BSN", "pii_nl_bsn"), ("SSN", "pii_us_ssn")] {
        let text = format!("{word} 174559434");
        assert_eq!(kinds(&text), one(kind, Level::High));
    }
    // And a word every form has makes neither act.
    for text in ["Vendor tax ID: 174559434", "Order ID number: 010111-1113"] {
        assert_eq!(kinds(text)[0].1, Level::Medium, "{text}");
    }
}

/// What a hurried hand writes: the own word of the number beside it, and small
/// letters, short names and spaces of its own.
#[test]
fn a_number_as_it_is_typed_is_found_beside_its_own_word() {
    let mut wrong = Vec::new();
    for (text, kind, level) in [
        // The own word of a number that has no public rule.
        ("РНОКПП: 3591636096", "pii_ua_rnokpp", Level::High),
        ("мій ІПН 3591636096, дякую", "pii_ua_rnokpp", Level::High),
        ("Tax number 3591636096", "pii_ua_rnokpp", Level::Medium),
        // Small letters in the number.
        ("NINO ab123456c", "pii_gb_nino", Level::High),
        ("NI number ab 12 34 56 c", "pii_gb_nino", Level::High),
        ("PPS number 1234567t", "pii_ie_ppsn", Level::High),
        ("PPSN 1234567Fa", "pii_ie_ppsn", Level::High),
        ("DNI 00054237a", "pii_es_dni", Level::High),
        ("DNI 00054237-a", "pii_es_dni", Level::High),
        ("cod. fisc. dmlpry77d15h501f", "pii_it_cf", Level::High),
        // Small letters in the word.
        ("my ssn is 536-90-4399", "pii_us_ssn", Level::High),
        ("your itin, still 912-70-1234?", "pii_us_itin", Level::High),
        ("pps 1234567T", "pii_ie_ppsn", Level::High),
        ("dit cpr, er det 0101111113?", "pii_dk_cpr", Level::High),
        ("mitt fnr er 02013299997", "pii_no_fnr", Level::High),
        ("mi dni es 00054237A", "pii_es_dni", Level::High),
        ("the nino is AB123456C", "pii_gb_nino", Level::High),
        // Groups.
        ("BSN 174 559 434", "pii_nl_bsn", Level::High),
        ("BSN 174.559.434", "pii_nl_bsn", Level::High),
        ("BSN 1745 59 434", "pii_nl_bsn", Level::High),
        ("BSN 1745.59.434", "pii_nl_bsn", Level::High),
        ("PPS number 1234567 T", "pii_ie_ppsn", Level::High),
        ("PPS number 1234567 FA", "pii_ie_ppsn", Level::High),
        ("NAF 28 12345678 40", "pii_es_naf", Level::Medium),
        (
            "Codice fiscale DMLPRY 77D15 H501F",
            "pii_it_cf",
            Level::High,
        ),
        ("AHV 756 1234 5678 97", "pii_ch_ahv", Level::High),
        // Words.
        ("Personnr. 010111-1113", "pii_dk_cpr", Level::High),
        ("F.nr. 02013299997", "pii_no_fnr", Level::High),
        ("Pers.nr 640823-3234", "pii_se_personnummer", Level::High),
        ("pnr 640823-3234", "pii_se_personnummer", Level::High),
        ("Uimhir PSP: 1234567T", "pii_ie_ppsn", Level::High),
        (
            "Numero d'assicurato 756.1234.5678.97",
            "pii_ch_ahv",
            Level::High,
        ),
        // Of the sentences of the second set: short names, other forms and other groups.
        ("податковий код 3591636096", "pii_ua_rnokpp", Level::High),
        (
            "My Ukrainian tax number is 3591636096",
            "pii_ua_rnokpp",
            Level::High,
        ),
        (
            "Запис 19900101-52682 в ID-картці",
            "pii_ua_unzr",
            Level::High,
        ),
        (
            "die steuernummer 86095742719",
            "pii_de_steuer_id",
            Level::High,
        ),
        ("IdNr 86/095/742/719", "pii_de_steuer_id", Level::High),
        ("versichertennr a000500015", "pii_de_kvnr", Level::High),
        ("social: 536904399", "pii_us_ssn", Level::High),
        ("mi seguro social es 536-90-4399", "pii_us_ssn", Level::High),
        (
            "national insurance AB-12-34-56-C",
            "pii_gb_nino",
            Level::High,
        ),
        ("national insurance ab-123456-c", "pii_gb_nino", Level::High),
        ("NIN AB123456C", "pii_gb_nino", Level::High),
        ("mon no avs 756 1234 5678 97", "pii_ch_ahv", Level::High),
        (
            "Swiss social security number 756.1234.5678.97",
            "pii_ch_ahv",
            Level::High,
        ),
        ("sofinummer 174 55 94 34", "pii_nl_bsn", Level::High),
        ("PPSN 1234567-T", "pii_ie_ppsn", Level::High),
        ("mon num de sécu 151024610204325", "pii_fr_nir", Level::High),
        (
            "N\u{B0} SS 1 51 02 46 102 043 25",
            "pii_fr_nir",
            Level::High,
        ),
        (
            "sécurité sociale 1 51 02 46 102043 25",
            "pii_fr_nir",
            Level::High,
        ),
        (
            "sécurité sociale 1.51.02.46.102.043.25",
            "pii_fr_nir",
            Level::High,
        ),
        (
            "sécurité sociale 151 02 46 102 043 25",
            "pii_fr_nir",
            Level::High,
        ),
        ("D.N.I.: 00.054.237-A", "pii_es_dni", Level::High),
        ("dni 00.054.237-a", "pii_es_dni", Level::High),
        (
            "numero de la seg social 281234567840",
            "pii_es_naf",
            Level::Medium,
        ),
        (
            "tessera sanitaria DML PRY 77D15 H501F",
            "pii_it_cf",
            Level::High,
        ),
        (
            "Swedish personal identity number 640823-3234",
            "pii_se_personnummer",
            Level::High,
        ),
        ("personnr 02013299997", "pii_no_fnr", Level::High),
        (
            "Norwegian national ID number 02013299997",
            "pii_no_fnr",
            Level::High,
        ),
        ("fnr 02.01.32 99997", "pii_no_fnr", Level::High),
    ] {
        let found = kinds(text);
        if found != one(kind, level) {
            wrong.push(format!("{text}: {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// And what is not found for it: small letters prove less than capitals do, and
/// some short names are words of their own.
#[test]
fn small_letters_and_groups_need_the_own_word() {
    for text in [
        "part ab123456c in stock",
        "part 1234567t in stock",
        "ref 00054237a",
        "ref dmlpry77d15h501f",
        "National ID 00054237a",
        "Tax ID 1234567t",
        "DNI 00054237b",
        "NINO qq123456a",
        "za 14 dni, faktura 12345678",
        "the ni\u{F1}o ab123456c",
        "nie X1234567L",
        "tin 536-90-4399",
        "Bestelling 174 559 434",
        "BSN 174 559 435",
        "BSN 174 559.434",
        "Lot 1234567 T",
        "Lot 1234567-T",
        "part a000500015 in stock",
        "versichertennr a000500016",
        "social media order 536904399",
        "bolts of ss 304, lot 536904399",
        "SS 536904399",
        "NI 12-34-56",
        "Bestelling 174 55 94 34",
        "AHV 756 1234 567 897",
        "fnr 02.01.32 99998",
        "Modelo 00.054.237-A",
    ] {
        assert_eq!(kinds(text), [], "{text}");
    }
    // These have a rule that few numbers pass, and are recorded without a word.
    for text in ["cf DMLPRY77D15H501F", "nir 151024610204325"] {
        assert_eq!(kinds(text)[0].1, Level::Medium, "{text}");
    }
}

/// How many of the numbers in `sentences` are acted on and how many only recorded. What
/// is not acted on is printed, and the share of each country.
fn shares(name: &str, sentences: &str) -> (usize, usize) {
    let mut of = std::collections::BTreeMap::<&str, [usize; 3]>::new();
    for line in sentences.lines() {
        let fields: Vec<_> = line.splitn(4, '|').collect();
        let [id, _, number, text] = fields[..] else {
            panic!("{line}");
        };
        let pack = ALL.iter().find(|pack| pack.id == id).unwrap();
        let at = text.find(number).unwrap();
        let found = alone(pack).scan(text);
        let whole = |f: &&Finding| f.start <= at && f.end >= at + number.len();
        let (what, said) = match found.iter().find(whole).map(|f| f.level) {
            Some(Level::High) => (0, None),
            Some(Level::Medium) => (1, Some("only recorded")),
            None => (2, Some("missed")),
        };
        of.entry(id).or_default()[what] += 1;
        if let Some(said) = said {
            println!("{said}: {line}");
        }
    }
    let sum = |what: usize| of.values().map(|n| n[what]).sum::<usize>();
    for (id, [acts, records, misses]) in &of {
        println!("SHARE {name} {id}: acts {acts}, recorded {records}, missed {misses}");
    }
    let (acts, records, misses) = (sum(0), sum(1), sum(2));
    println!("SHARE {name}: acts {acts}, recorded {records}, missed {misses}");
    assert_eq!(acts + records + misses, 130);
    (acts, records)
}

/// Sentences by somebody who had not seen the words of the packs, about numbers made up
/// or published by the authorities. The packs were improved on the first two sets, so
/// those are regression tests, and not on the third, which says how much is found in new
/// text.
#[test]
fn most_of_what_people_write_is_found() {
    const FIRST: &str = include_str!("../../../testdata/pii/independent.txt");
    const SECOND: &str = include_str!("../../../testdata/pii/independent-2.txt");
    const THIRD: &str = include_str!("../../../testdata/pii/independent-3.txt");
    // What was measured on 2027-01-01, never less.
    for (name, sentences, act, found) in [
        ("first", FIRST, 102, 119),
        ("second", SECOND, 82, 105),
        ("unseen", THIRD, 76, 94),
    ] {
        let (acts, records) = shares(name, sentences);
        assert!(acts >= act, "{name}: {acts} act");
        assert!(acts + records >= found, "{name}: {acts} and {records}");
    }
}

/// The business letters of the same author, twenty for each country: orders, invoices,
/// accounts and registrations of firms. No number in them is a person's.
#[test]
fn the_numbers_of_a_business_are_not_taken_for_a_persons() {
    const LETTERS: &str = include_str!("../../../testdata/pii/business.txt");
    let scanner = everything();
    let (mut acts, mut records) = (0, 0);
    for line in LETTERS.lines() {
        let (_, text) = line.split_once('|').unwrap();
        for found in scanner.scan(text) {
            let what = if found.level == Level::High {
                acts += 1;
                "acted on"
            } else {
                records += 1;
                "recorded"
            };
            println!("BUSINESS {what} {}: {line}", found.kind);
        }
    }
    println!("BUSINESS: acted on {acts}, recorded {records}");
    assert_eq!(LETTERS.lines().count(), 260);
    // What was measured on 2027-01-01, before the packs learnt more names and after it:
    // never more. The one acted on is a phone to the scanner, in a Danish payment code.
    assert!(acts <= 1 && records <= 10, "{acts} and {records}");
}

#[test]
fn a_siret_in_a_french_invoice_is_not_a_card_and_the_card_beside_it_is_found() {
    assert_eq!(
        kinds("SIRET 73282932000074, carte 4111 1111 1111 1111"),
        [
            ("pii_fr_siret".to_string(), Level::Medium),
            ("pii_card".to_string(), Level::High)
        ]
    );
}

/// Each example, and 500 valid numbers of each kind, with no word, with their
/// own and with one of every other pack: never two findings on one number, and
/// with its own word it is always found.
#[test]
fn all_packs_on_one_number_is_one_finding() {
    let scanner = everything();
    let mut random = Random(5);
    let specs = specs();
    for (_, spec, case) in &specs {
        let mut numbers: Vec<String> = case.right.iter().map(|n| n.to_string()).collect();
        for _ in 0..200_000 {
            if numbers.len() >= 500 {
                break;
            }
            let n = random.below(spec.layouts.len() as u64) as usize;
            let number = random.like(&spec.layouts[n]);
            let same = number.bytes().all(|b| b == number.as_bytes()[0]);
            let compact = number.to_ascii_uppercase();
            if !same && (spec.check)(compact.as_bytes()) == Verdict::Valid {
                numbers.push(number);
            }
        }
        let own = spec.words[0].text;
        for (i, number) in numbers.iter().enumerate() {
            let other = specs[i % specs.len()].1.words[0].text;
            for before in ["see", own, other] {
                let text = format!("{before} {number} end");
                let found = scan(&scanner, &text);
                assert!(found.len() <= 1, "{text}: {found:?}");
                assert!(before != own || found.len() == 1, "{text}: nothing");
            }
        }
    }
}

/// What a number needs its word for is never found by itself.
#[test]
fn random_numbers_without_a_word_yield_nothing_for_classes_that_need_one() {
    let mut random = Random(3);
    for (pack, spec, _) in specs() {
        if spec.class == Class::Strong || spec.self_labelled {
            continue;
        }
        let scanner = alone(pack);
        for _ in 0..200 {
            let numbers: Vec<String> = (0..100).map(|_| random.like(&spec.layouts[0])).collect();
            let found = scan(&scanner, &numbers.join(", "));
            assert!(
                found.iter().all(|f| f.kind != spec.kind),
                "{}: {found:?}",
                spec.kind
            );
        }
    }
}

/// How many random digits in ten thousand each rule lets through. A rule that
/// is dropped or loosened moves out of its range.
#[test]
fn random_digits_pass_a_rule_at_the_documented_rate() {
    const RATES: &[(&str, usize, u32, u32)] = &[
        ("pii_ua_unzr", 13, 0, 8),
        ("pii_de_steuer_id", 11, 25, 65),
        ("pii_us_ssn", 9, 8_600, 9_000),
        ("pii_us_itin", 9, 380, 540),
        ("pii_us_ein", 9, 7_900, 8_800),
        ("pii_us_npi", 10, 150, 250),
        ("pii_gb_nhs", 10, 830, 990),
        ("pii_nl_bsn", 9, 820, 990),
        ("pii_fr_nir", 15, 35, 85),
        ("pii_fr_spi", 13, 1, 8),
        ("pii_fr_siren", 9, 920, 1_080),
        ("pii_it_piva", 11, 920, 1_080),
        ("pii_dk_cpr", 10, 320, 420),
        ("pii_dk_cvr", 8, 830, 990),
        ("pii_se_personnummer", 10, 50, 100),
        ("pii_no_fnr", 11, 10, 40),
        ("pii_no_orgnr", 9, 130, 235),
    ];
    let mut random = Random(9);
    for (kind, len, least, most) in RATES {
        let (_, spec, _) = specs()
            .into_iter()
            .find(|(_, spec, _)| spec.kind == *kind)
            .unwrap();
        let valid = (0..100_000)
            .filter(|_| (spec.check)(random.digits(*len).as_bytes()) == Verdict::Valid)
            .count();
        let rate = valid as u32 / 10;
        println!("{kind}: {rate} in 10000");
        assert!((*least..=*most).contains(&rate), "{kind}: {rate} in 10000");
    }
}

/// A business number that passes the rule of a person's number of the same
/// country, beside a business word. It is never hidden, and where the rule
/// alone proves little it is not even recorded.
#[test]
fn a_business_number_of_the_same_shape_is_never_hidden() {
    let scanner = everything();
    for (text, recorded) in [
        ("Рахунок № 3591636096 від 14.03.2026", false),
        ("Серійний номер 19900101-52682", true),
        ("Auftragsnummer 86095742719 ist versandbereit", true),
        ("Seriennummer A000500015", false),
        ("PO 536-90-4399 approved by purchasing", false),
        ("Quote 912-70-1234 is valid for 30 days", false),
        ("Order 943 476 5919 is ready for collection", false),
        ("Purchase order AB123456C approved", false),
        ("Artikel 756.9217.0769.85 an Lager", false),
        ("Ordernummer 174559434 is verzonden", false),
        ("Stock code 1234567FA, 25 items", false),
        ("Commande 3023217600053 expédiée", true),
        ("Numéro de série 253072B07300470", true),
        ("Pedido 00054237A enviado", false),
        ("Referencia X1234567L en almacén", false),
        ("Albarán 281234567840, 25 unidades", false),
        ("Codice articolo DMLPRY77D15H501F", true),
        ("Ordre 010111-1113 er afsendt", false),
        ("Ordernummer 6408233234 har skickats", true),
        ("Ordrenummer 02013299997 er sendt", true),
    ] {
        let found = scan(&scanner, text);
        for finding in &found {
            assert_eq!(finding.action(DlpMode::Block), Action::Record, "{text}");
        }
        assert_eq!(!found.is_empty(), recorded, "{text}: {found:?}");
    }
}

/// Invoices, orders and letters with every `#` a random digit. Few of them are
/// recorded, and nothing is hidden but the odd serial number of fifteen digits
/// that starts, measures and adds up as a card: no rule can tell it from one.
#[test]
fn business_text_in_every_language_is_quiet() {
    // The name, the text and how many of a thousand lines may be recorded.
    const TEXTS: &[(&str, &str, usize)] = &[
        (
            "uk",
            include_str!("../../../testdata/pii/corpus/uk.txt"),
            95,
        ),
        (
            "de",
            include_str!("../../../testdata/pii/corpus/de.txt"),
            15,
        ),
        (
            "en_us",
            include_str!("../../../testdata/pii/corpus/en_us.txt"),
            10,
        ),
        (
            "en_gb",
            include_str!("../../../testdata/pii/corpus/en_gb.txt"),
            12,
        ),
        (
            "de_ch",
            include_str!("../../../testdata/pii/corpus/de_ch.txt"),
            30,
        ),
        (
            "fr_ch",
            include_str!("../../../testdata/pii/corpus/fr_ch.txt"),
            25,
        ),
        (
            "it_ch",
            include_str!("../../../testdata/pii/corpus/it_ch.txt"),
            30,
        ),
        (
            "nl",
            include_str!("../../../testdata/pii/corpus/nl.txt"),
            150,
        ),
        (
            "en_ie",
            include_str!("../../../testdata/pii/corpus/en_ie.txt"),
            12,
        ),
        (
            "fr",
            include_str!("../../../testdata/pii/corpus/fr.txt"),
            40,
        ),
        (
            "es",
            include_str!("../../../testdata/pii/corpus/es.txt"),
            12,
        ),
        (
            "it",
            include_str!("../../../testdata/pii/corpus/it.txt"),
            40,
        ),
        (
            "da",
            include_str!("../../../testdata/pii/corpus/da.txt"),
            40,
        ),
        (
            "sv",
            include_str!("../../../testdata/pii/corpus/sv.txt"),
            150,
        ),
        (
            "nb",
            include_str!("../../../testdata/pii/corpus/nb.txt"),
            35,
        ),
    ];
    let scanner = everything();
    let mut random = Random(13);
    for (name, text, most) in TEXTS {
        let (mut recorded, mut as_cards) = (0, 0);
        for _ in 0..200 {
            let filled: String = text
                .chars()
                .map(|c| match c {
                    '#' => char::from(b'0' + random.below(10) as u8),
                    _ => c,
                })
                .collect();
            for finding in scan(&scanner, &filled) {
                let line = filled[..finding.start].rfind('\n').map_or(0, |i| i + 1);
                let line = filled[line..].lines().next();
                let digits = filled[finding.start..finding.end]
                    .bytes()
                    .filter(u8::is_ascii_digit)
                    .count();
                if finding.level == Level::High && finding.kind == "pii_card" && digits >= 15 {
                    as_cards += 1;
                    continue;
                }
                assert_eq!(finding.level, Level::Medium, "{name}: {line:?} {finding:?}");
                recorded += 1;
            }
        }
        // In a thousand lines, three thousand of each text.
        let rate = recorded / 3;
        println!("{name}: {rate} recorded in a thousand lines, {as_cards} cards in three");
        assert!(as_cards <= 5, "{name}: {as_cards}");
        assert!(rate <= *most, "{name}: {rate}");
    }
}

/// Every kind in sentences of its country and in English, with each of its
/// words and in every way it is written.
#[test]
fn synthetic_sentences_are_all_found() {
    const SENTENCES: &str = include_str!("../../../testdata/pii/sentences.txt");
    let mut tried = std::collections::BTreeMap::new();
    for (pack, spec, case) in specs() {
        let scanner = alone(pack);
        let sentences: Vec<_> = SENTENCES
            .lines()
            .filter_map(|line| line.split_once('|'))
            .filter(|(id, _)| *id == pack.id)
            .collect();
        assert!(sentences.len() >= 5, "{}", pack.id);
        for (_, sentence) in sentences {
            for word in spec.words {
                for layout in spec.layouts {
                    for number in case.right.iter().flat_map(|n| written(n, layout)) {
                        let text = sentence
                            .replace("{word}", word.text)
                            .replace("{number}", &number);
                        let found = scan(&scanner, &text);
                        assert_eq!(found.len(), 1, "{text}: {found:?}");
                        assert_eq!(found[0].kind, spec.kind, "{text}");
                        assert_eq!(&text[found[0].start..found[0].end], number, "{text}");
                        *tried.entry(pack.id).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    println!("sentences by country, all found: {tried:?}");
}

/// Single texts, each with what the scanner does about it with everything
/// turned on: `act`, `flag` or `none`.
#[test]
fn each_case_has_its_outcome() {
    const CASES: &str = include_str!("../../../testdata/pii/cases.txt");
    let packs: Vec<_> = ALL.iter().map(|pack| (*pack, DlpMode::Block)).collect();
    let scanner = Scanner::new(DlpMode::Block, &packs).with_auth(DlpMode::Block);
    let mut wrong = Vec::new();
    for line in CASES.lines() {
        let mut fields = line.splitn(3, '|');
        let mut field = || fields.next().unwrap();
        let (id, expected, text) = (field(), field(), field());
        let found = match text.starts_with('{') {
            true => scan_json(text, false, &scanner).unwrap().pii,
            false => scanner.scan(text),
        };
        let acts = found
            .iter()
            .any(|f| f.action(DlpMode::Block) == Action::Block);
        let outcome = match (acts, found.is_empty()) {
            (true, _) => "act",
            (_, false) => "flag",
            _ => "none",
        };
        if outcome != expected {
            wrong.push(format!("{id}: {outcome}, not {expected}: {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A document as a program would send one: the word is the name of a field, and
/// the number is its value or a number of its own.
#[test]
fn a_number_in_a_field_named_after_it_is_masked() {
    let mut masked = [0; 2];
    for (pack, spec, case) in specs() {
        let scanner = alone(pack);
        let acts = with_a_word(spec.class) == Level::High;
        let layouts = spec.layouts.iter();
        for number in layouts.flat_map(|l| case.right.iter().flat_map(|n| written(n, l))) {
            let bare = number.bytes().all(|b| b.is_ascii_digit()) && !number.starts_with('0');
            let mut values = vec![format!("\"{number}\"")];
            values.extend(bare.then_some(number));
            for (i, value) in values.iter().enumerate() {
                let text = format!(
                    r#"{{"n": 1.50, "{}" : {value},"note":"\u0041 \/"}}"#,
                    spec.words[0].text
                );
                let out = mask_json(&text, true, &scanner).unwrap();
                serde_json::from_str::<serde_json::Value>(&out).unwrap();
                if !acts {
                    assert_eq!(out, text, "{}", pack.id);
                    continue;
                }
                let (before, after) = text.split_once(value.as_str()).unwrap();
                let hidden = out
                    .strip_prefix(before)
                    .and_then(|out| out.strip_suffix(after));
                assert!(
                    hidden.is_some_and(|h| h.starts_with("\"[REDACTED:pii_")),
                    "{text} became {out}"
                );
                masked[i] += 1;
            }
        }
    }
    assert!(masked[0] > 20 && masked[1] > 10, "{masked:?}");
}
