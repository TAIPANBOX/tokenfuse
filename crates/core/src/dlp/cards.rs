//! Which card numbers are sure enough to act on.
//!
//! One number in ten passes Luhn by chance, so a number that also starts and
//! measures as a card network says is High on its own, and any other needs a
//! word for a card beside it. Without the word it is still recorded.
//!
//! Every row was read on 2026-12-30 in a document of the network itself or of
//! the one that carries it. A network whose document could not be read (Mir,
//! RuPay, Humo, Uzcard, BORICA) or does not give the length (UATP, Visa of 13
//! digits) has no row: its cards are Medium until the word is there.

use super::context::Word;
use super::{check, part_of_a_decimal, Level};

/// Numbers that start with anything from `from` to `to`, two starts of one
/// length, and have from `shortest` to `longest` digits.
struct Range {
    from: &'static str,
    to: &'static str,
    shortest: usize,
    longest: usize,
}

const fn range(from: &'static str, to: &'static str, shortest: usize, longest: usize) -> Range {
    Range {
        from,
        to,
        shortest,
        longest,
    }
}

const RANGES: &[Range] = &[
    // Visa, "8-Digit BIN Expansion FAQ, Merchants".
    range("4", "4", 16, 16),
    range("4", "4", 19, 19),
    // Mastercard Developers: BIN Lookup, "Support", for the ranges; the Click to
    // Pay test cards of both ranges for the length.
    range("51", "55", 16, 16),
    range("2221", "2720", 16, 16),
    // Maestro, the same "Support" page. It gives no length, so any will do:
    // four digits of a start are enough to tell it by.
    range("6390", "6390", 13, 19),
    range("6700", "6799", 13, 19),
    // American Express, "Getting Started", Global Merchant Services.
    range("34", "34", 15, 15),
    range("37", "37", 15, 15),
    // Discover Global Network, "IIN Range Summary": Discover,
    range("6011", "6011", 16, 19),
    range("6440", "6589", 16, 19),
    // Diners Club,
    range("3000", "3059", 16, 19),
    range("3095", "3095", 16, 19),
    range("36", "36", 14, 19),
    range("38", "39", 16, 19),
    // JCB,
    range("3088", "3094", 16, 19),
    range("3096", "3102", 16, 19),
    range("3112", "3120", 16, 19),
    range("3158", "3159", 16, 19),
    range("3337", "3349", 16, 19),
    range("3528", "3589", 16, 19),
    // and UnionPay, whose own site gives the whole of 62.
    range("62", "62", 16, 19),
    range("8100", "8171", 16, 19),
    // Dankort, "Dankort Schemeregler", B.3.8. With Visa on it, 4571, it is a
    // Visa number.
    range("5019", "5019", 16, 16),
    // PROSTIR: the National Bank of Ukraine's order on issuer numbers, 2.8, and
    // the system's rules, 1.5.
    range("9804", "9804", 16, 16),
    // Troy, "Brand Guideline 2026": the numbers on its sample cards.
    range("9792", "9792", 16, 16),
    // Napas, "Napas Domestic Card". It gives no length.
    range("9704", "9704", 13, 19),
    // China T-Union: the Shanghai transport commission.
    range("31047700", "31047700", 19, 19),
];

const fn word(text: &'static str) -> Word<'static> {
    Word {
        text,
        acronym: false,
    }
}

/// What a card is called beside its number.
pub(super) const WORDS: &[Word<'static>] = &[
    word("card"),
    word("card number"),
    word("credit card"),
    word("debit card"),
    word("cardholder"),
    Word {
        text: "PAN",
        acronym: true,
    },
    word("Visa"),
    word("Mastercard"),
    word("Amex"),
    word("American Express"),
    word("Diners"),
    word("Maestro"),
    word("Dankort"),
    word("Kreditkarte"),
    word("Kartennummer"),
    word("EC-Karte"),
    word("carte bancaire"),
    word("carte de crédit"),
    word("numéro de carte"),
    word("tarjeta"),
    word("tarjeta de crédito"),
    word("carta di credito"),
    word("numero di carta"),
    word("creditcard"),
    word("kaartnummer"),
    word("kortnummer"),
    word("kreditkort"),
    word("betalingskort"),
    word("bankkort"),
    word("картка"),
    word("картки"),
    word("карта"),
    word("номер картки"),
    word("платіжна картка"),
];

/// Whether a network numbers its cards like this.
fn is_a_networks(digits: &str) -> bool {
    RANGES.iter().any(|r| {
        (r.shortest..=r.longest).contains(&digits.len())
            && digits
                .get(..r.from.len())
                .is_some_and(|start| r.from <= start && start <= r.to)
    })
}

/// How sure a number that passed Luhn is a card. Thirteen or fourteen digits need
/// the word whatever they start with: serial numbers and article codes have
/// thirteen, a time written as `20261230144500` has fourteen, and no network
/// says that its cards have thirteen.
pub(super) fn level(digits: &str, beside_a_word: bool) -> Level {
    if beside_a_word || (digits.len() > 14 && is_a_networks(digits)) {
        Level::High
    } else {
        Level::Medium
    }
}

/// The ways a card's digits are set apart.
const GROUPS: &[&[usize]] = &[&[4, 4, 4, 4], &[4, 4, 4, 4, 3], &[4, 6, 5], &[4, 6, 4]];

/// A run of digits that no letter touches.
struct Digits {
    start: usize,
    end: usize,
    /// One space or dash stands between it and the run before it.
    linked: bool,
}

/// Every stretch of `text` that is a network's number by its start, its length,
/// its groups and Luhn, whatever digits stand next to it: people write a card,
/// its date and its code in one line. Also how many groups were compared.
pub(super) fn written_as_cards(text: &str) -> (Vec<(usize, usize)>, usize) {
    let runs = runs(text);
    let mut out = Vec::new();
    let mut steps = 0;
    let mut take = |from: usize, to: usize| {
        let digits: String = text[from..to]
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if is_a_networks(&digits)
            && check::luhn(digits.as_bytes())
            && !part_of_a_decimal(text.as_bytes(), from, to)
        {
            out.push((from, to));
        }
    };
    for (i, run) in runs.iter().enumerate() {
        steps += 1;
        if (13..=19).contains(&(run.end - run.start)) {
            take(run.start, run.end);
        }
        for groups in GROUPS {
            let Some(window) = runs.get(i..i + groups.len()) else {
                continue;
            };
            let fits = window
                .iter()
                .zip(*groups)
                .enumerate()
                .take_while(|(n, (run, len))| {
                    run.end - run.start == **len && (*n == 0 || run.linked)
                })
                .count();
            steps += fits + 1;
            if fits == groups.len() {
                take(run.start, window[fits - 1].end);
            }
        }
    }
    (out, steps)
}

fn runs(text: &str) -> Vec<Digits> {
    let bytes = text.as_bytes();
    let touches = |c: char| c.is_alphanumeric() || c == '_';
    let mut out: Vec<Digits> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if text[..start].chars().next_back().is_some_and(touches)
            || text[i..].chars().next().is_some_and(touches)
        {
            continue;
        }
        let linked = out
            .last()
            .is_some_and(|before| start == before.end + 1 && b" -".contains(&bytes[before.end]));
        out.push(Digits {
            start,
            end: i,
            linked,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_is_found_beside_its_date_and_its_code() {
        let find = |text: &str| -> Vec<String> {
            written_as_cards(text)
                .0
                .into_iter()
                .map(|(a, b)| text[a..b].to_string())
                .collect()
        };
        for (text, card) in [
            ("4111 1111 1111 1111 123", "4111 1111 1111 1111"),
            ("4111111111111111 12 28 123", "4111111111111111"),
            ("7 4111-1111-1111-1111 12/28", "4111-1111-1111-1111"),
            ("3782 822463 10005 1234", "3782 822463 10005"),
        ] {
            assert_eq!(find(text), [card], "{text}");
        }
        for text in [
            "4111 1111 1111 1112 123",
            "41 11 1111 1111 1111 123",
            "x4111111111111111 123",
            "0.4111111111111111",
            "1111 1111 1111 1117 123",
        ] {
            assert!(find(text).is_empty(), "{text}");
        }
    }

    /// `start` and zeros up to `len` digits.
    fn number(start: &str, len: usize) -> String {
        format!("{start:0<len$}")
    }

    #[test]
    fn every_network_row_is_high_at_each_of_its_lengths() {
        for r in RANGES {
            assert_eq!(r.from.len(), r.to.len(), "{}", r.from);
            assert!(r.from <= r.to && r.shortest <= r.longest, "{}", r.from);
            for len in (r.shortest..=r.longest).filter(|len| *len > 14) {
                for start in [r.from, r.to] {
                    let n = number(start, len);
                    assert_eq!(level(&n, false), Level::High, "{n}");
                }
            }
        }
    }

    #[test]
    fn a_number_just_outside_a_row_is_medium() {
        for (start, len) in [
            ("4", 13),
            ("4", 15),
            ("4", 17),
            ("50", 16),
            ("56", 16),
            ("51", 15),
            ("51", 17),
            ("2220", 16),
            ("2721", 16),
            ("34", 16),
            ("35", 15),
            ("6010", 16),
            ("6012", 16),
            ("6439", 16),
            ("6590", 16),
            ("6011", 15),
            ("3060", 16),
            ("3087", 16),
            ("3103", 16),
            ("3527", 16),
            ("3590", 16),
            ("8099", 16),
            ("8172", 16),
            ("9805", 16),
            ("9804", 19),
            ("31047701", 19),
            ("31047700", 18),
        ] {
            let n = number(start, len);
            assert_eq!(level(&n, false), Level::Medium, "{n}");
            assert_eq!(level(&n, true), Level::High, "{n}");
        }
    }

    #[test]
    fn a_card_of_thirteen_or_fourteen_digits_without_the_word_is_medium() {
        for (start, len) in [
            ("36", 14),
            ("2026", 14),
            ("6700", 14),
            ("6700", 13),
            ("9704", 13),
        ] {
            let n = number(start, len);
            assert_eq!(level(&n, false), Level::Medium, "{n}");
            assert_eq!(level(&n, true), Level::High, "{n}");
        }
    }

    /// Milliseconds since 1970, which logs and JSON are full of.
    #[test]
    fn a_timestamp_is_not_a_network() {
        for n in ["1798639200000", "1798639200000000", "1798639200000000000"] {
            assert_eq!(level(n, false), Level::Medium, "{n}");
        }
    }
}
