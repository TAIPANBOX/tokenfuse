//! Checksum arithmetic the country rules share. Every function takes the
//! compact form of a number, ASCII and without separators, and answers `false`
//! for anything that is not the digits it expects.

/// The value of each byte as a digit; `None` when one of them is not a digit.
fn digits(s: &[u8]) -> Option<Vec<u32>> {
    s.iter().map(|b| (*b as char).to_digit(10)).collect()
}

/// Each digit times its weight, added up. `None` unless `s` is digits and has
/// exactly one weight for each.
pub fn weighted_sum(s: &[u8], weights: &[u32]) -> Option<u32> {
    if s.len() != weights.len() {
        return None;
    }
    Some(digits(s)?.iter().zip(weights).map(|(d, w)| d * w).sum())
}

/// A run of digits as a number; `None` past 19 digits, which may not fit.
pub fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 19 {
        return None;
    }
    Some(digits(s)?.iter().fold(0, |n, d| n * 10 + u64::from(*d)))
}

/// ISO/IEC 7812 mod 10, "Luhn": every second digit from the right doubled.
pub fn luhn(s: &[u8]) -> bool {
    let Some(d) = digits(s).filter(|d| !d.is_empty()) else {
        return false;
    };
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| match (i % 2, d * 2) {
            (0, _) => *d,
            (_, twice) if twice > 9 => twice - 9,
            (_, twice) => twice,
        })
        .sum();
    sum.is_multiple_of(10)
}

/// GS1 mod 10 over thirteen digits: weights 1 and 3 in turn.
pub fn ean13(s: &[u8]) -> bool {
    const WEIGHTS: [u32; 13] = [1, 3, 1, 3, 1, 3, 1, 3, 1, 3, 1, 3, 1];
    weighted_sum(s, &WEIGHTS).is_some_and(|sum| sum.is_multiple_of(10))
}

/// ISO/IEC 7064 mod 11,10: the last digit checks the ones before it.
pub fn mod_11_10(s: &[u8]) -> bool {
    let Some(d) = digits(s) else {
        return false;
    };
    let Some((check, body)) = d.split_last().filter(|(_, body)| !body.is_empty()) else {
        return false;
    };
    let mut product = 10;
    for digit in body {
        let sum = match (digit + product) % 10 {
            0 => 10,
            n => n,
        };
        product = 2 * sum % 11;
    }
    (11 - product) % 10 == *check
}

/// Whether the day exists. A year may be given by its last two digits: then
/// every fourth is a leap year, `00` included, as in 2000.
pub fn real_date(year: u64, month: u64, day: u64) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=last).contains(&day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly one last digit out of ten completes `body`: this is what makes
    /// one wrong digit visible, and a formula that ignores its input fails it.
    fn one_check_digit(body: &str, valid: fn(&[u8]) -> bool, check: char) {
        let hits: Vec<char> = ('0'..='9')
            .filter(|c| valid(format!("{body}{c}").as_bytes()))
            .collect();
        assert_eq!(hits, vec![check], "{body}");
    }

    #[test]
    fn a_checksum_accepts_its_published_example_and_no_other_last_digit() {
        one_check_digit("411111111111111", luhn, '1');
        one_check_digit("7328293200007", luhn, '4');
        one_check_digit("756921707698", ean13, '5');
        one_check_digit("756123456789", ean13, '7');
        one_check_digit("8609574271", mod_11_10, '9');
    }

    #[test]
    fn a_checksum_refuses_what_is_not_its_digits() {
        for valid in [luhn, ean13, mod_11_10] {
            for bad in ["", "7", "75692170769a5", "\u{664}\u{665}"] {
                assert!(!valid(bad.as_bytes()), "{bad:?}");
            }
        }
        assert!(!ean13(b"0"), "too short for its weights");
        assert_eq!(weighted_sum(b"123", &[1, 2]), None);
        assert_eq!(weighted_sum(b"123", &[3, 2, 1]), Some(10));
        assert_eq!(number(b"0042"), Some(42));
        assert_eq!(number(b"12345678901234567890"), None);
        assert_eq!(number(b"4a"), None);
    }

    #[test]
    fn a_date_is_a_day_of_the_calendar() {
        for (y, m, d) in [(1990, 1, 31), (2024, 2, 29), (2000, 2, 29), (0, 2, 29)] {
            assert!(real_date(y, m, d), "{y}-{m}-{d}");
        }
        for (y, m, d) in [
            (1990, 1, 32),
            (1990, 4, 31),
            (2023, 2, 29),
            (1900, 2, 29),
            (1990, 0, 1),
            (1990, 13, 1),
            (1990, 1, 0),
        ] {
            assert!(!real_date(y, m, d), "{y}-{m}-{d}");
        }
    }
}
