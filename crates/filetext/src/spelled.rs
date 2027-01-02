//! What a text says in another spelling.
//!
//! A workbook may keep a number as `4.1E15` and a letter as `_x0034_`, and shows neither.

/// The furthest the point of a number is moved. Nothing that names a person has more digits.
const FURTHEST: i32 = 40;
/// The most digits of a number that is written out.
const MOST_DIGITS: usize = 64;

/// The text in each spelling that differs from the one it has.
pub(crate) fn others(text: &str) -> Vec<String> {
    let letters = unescaped(text);
    let numbers = written_out(letters.as_deref().unwrap_or(text));
    letters.into_iter().chain(numbers).collect()
}

/// The letters for which a workbook writes their code: `_x0034_` is a 4.
fn unescaped(text: &str) -> Option<String> {
    let mut all = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("_x") {
        all.push_str(before);
        let code = after.get(..4).filter(|_| after.get(4..5) == Some("_"));
        let code = code.filter(|code| code.chars().all(|c| c.is_ascii_hexdigit()));
        let code = code.and_then(|code| u32::from_str_radix(code, 16).ok());
        if let Some(letter) = code.and_then(char::from_u32) {
            all.push(letter);
            rest = after.get(5..).unwrap_or_default();
        } else {
            all.push_str("_x");
            rest = after;
        }
    }
    all.push_str(rest);
    (all != text).then_some(all)
}

/// The text with each whole number that has an exponent written out in its digits.
fn written_out(text: &str) -> Option<String> {
    let mut all = String::new();
    let mut done = 0;
    for (at, _) in text.match_indices(['e', 'E']) {
        let Some((kept, number, ends)) = number_around(text, done, at) else {
            continue;
        };
        all.push_str(kept);
        all.push_str(&number);
        done = ends;
    }
    all.push_str(text.get(done..).unwrap_or_default());
    (done > 0).then_some(all)
}

/// The number whose `e` stands at `at`: what stands between `from` and it, its digits, and
/// where it ends.
fn number_around(text: &str, from: usize, at: usize) -> Option<(&str, String, usize)> {
    let before = text.get(from..at)?;
    let kept = before.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let digits = before.get(kept.len()..)?;
    let after = text.get(at.checked_add(1)?..)?;
    let unsigned = after.strip_prefix(['+', '-']).unwrap_or(after);
    let rest = unsigned.trim_start_matches(|c: char| c.is_ascii_digit());
    let exponent = after.get(..after.len().checked_sub(rest.len())?)?;
    let is_of_a_word = |c: char| c.is_alphanumeric() || c == '_';
    if kept.ends_with(is_of_a_word) || rest.starts_with(is_of_a_word) {
        return None;
    }
    let number = whole(digits, exponent.parse().ok()?)?;
    Some((kept, number, text.len().checked_sub(rest.len())?))
}

/// The digits of a number that is whole once its point is moved.
fn whole(digits: &str, moved: i32) -> Option<String> {
    let (before, after) = digits.split_once('.').unwrap_or((digits, ""));
    let few = (1..=MOST_DIGITS).contains(&before.len().saturating_add(after.len()));
    if !few || after.contains('.') || moved.unsigned_abs() > FURTHEST.unsigned_abs() {
        return None;
    }
    let all = format!("{before}{after}");
    let zeros = moved.checked_sub(i32::try_from(after.len()).ok()?)?;
    let many = usize::try_from(zeros.unsigned_abs()).ok()?;
    let all = if zeros < 0 {
        let (whole, part) = all.split_at_checked(all.len().checked_sub(many)?)?;
        part.chars().all(|c| c == '0').then(|| whole.to_string())?
    } else {
        format!("{all}{}", "0".repeat(many))
    };
    let whole = all.trim_start_matches('0');
    Some(if whole.is_empty() { "0" } else { whole }.to_string())
}

/// The digits of a stored number that is whole and not below zero.
pub(crate) fn digits_of(number: &str) -> Option<String> {
    let number = number.trim();
    let (digits, moved) = match number.split_once(['e', 'E']) {
        Some((digits, moved)) => (digits, moved.parse().ok()?),
        None => (number, 0),
    };
    let plain = digits.chars().all(|c| c.is_ascii_digit() || c == '.');
    whole(digits, moved).filter(|_| plain)
}

/// The words at the head or the foot of a page, without the codes between them: `&B` is
/// bold and `&12` a size, and `&L`, `&C` and `&R` begin a part of their own.
pub(crate) fn without_codes(text: &str) -> String {
    let mut all = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        all.push_str(before);
        let Some(code) = after.chars().next() else {
            break;
        };
        let inside = after.strip_prefix(code).unwrap_or_default();
        rest = match code {
            '"' => inside.split_once('"').map_or("", |(_, rest)| rest),
            'K' => inside.get(6..).unwrap_or_default(),
            '0'..='9' => inside.trim_start_matches(|c: char| c.is_ascii_digit()),
            _ => inside,
        };
        match code {
            '&' => all.push('&'),
            // A part of its own, or something that is put in: a page, a date, a name.
            'L' | 'C' | 'R' | 'P' | 'N' | 'D' | 'T' | 'A' | 'F' | 'Z' | 'G' => all.push('\n'),
            _ => {}
        }
    }
    all.push_str(rest);
    all
}
