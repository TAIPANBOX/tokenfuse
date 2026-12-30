//! Passwords and one-time codes. Neither has a form of its own, so each is
//! found only by the word that introduces it and how the two are joined.

use super::context::{letters_of, Word, WordBook, Words};
use regex::Regex;
use std::ops::Range;
use std::sync::OnceLock;

pub(super) const PASSWORD: &str = "pii_password";
pub(super) const CODE: &str = "pii_one_time_code";

const PASSWORD_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "Passwort",
    "Kennwort",
    "mot de passe",
    "contraseña",
    "clave de acceso",
    "wachtwoord",
    "lösenord",
    "adgangskode",
    "passord",
    "пароль",
    "пароля",
    "паролем",
];

/// Never the word `code` alone: an error, a zip and a status have codes too.
const CODE_WORDS: &[&str] = &[
    "verification code",
    "login code",
    "security code",
    "confirmation code",
    "authentication code",
    "auth code",
    "one-time code",
    "one-time password",
    "one-time passcode",
    "passcode",
    "2FA code",
    "Bestätigungscode",
    "Sicherheitscode",
    "Einmalcode",
    "code de vérification",
    "code de sécurité",
    "código de verificación",
    "código de seguridad",
    "codice di verifica",
    "codice di sicurezza",
    "verificatiecode",
    "beveiligingscode",
    "bekræftelseskode",
    "engangskode",
    "verifieringskod",
    "engångskod",
    "bekreftelseskode",
    "код підтвердження",
    "коду підтвердження",
    "одноразовий код",
    "одноразовий пароль",
    "код із SMS",
    "код з SMS",
];

const CODE_ACRONYMS: &[&str] = &["OTP", "TAN"];

/// How far after its word a code may start, in characters.
const CODE_WITHIN: usize = 30;

/// Values that stand where a password would.
const STAND_INS: &[&str] = &["changeme", "redacted", "example", "undefined"];

fn book() -> &'static WordBook {
    static BOOK: OnceLock<WordBook> = OnceLock::new();
    BOOK.get_or_init(|| {
        let mut book = WordBook::default();
        let mut file = |words: &[&'static str], acronym, id| {
            for &text in words {
                book.add(Word { text, acronym }, id);
            }
        };
        file(PASSWORD_WORDS, false, 0);
        file(CODE_WORDS, false, 1);
        file(CODE_ACRONYMS, true, 1);
        book
    })
}

/// Every password and code in `text`: its kind and where its value stands.
/// `field` is where a value that is all of a field stands, or nothing: it needs
/// no quotation mark to end it.
pub(super) fn secrets_of_people(
    text: &str,
    words: &Words<'_>,
    field: Range<usize>,
) -> Vec<(&'static str, usize, usize)> {
    let mut out = Vec::new();
    for (word, start, end) in words.all(book()) {
        // A one-time password is introduced like any other and may have letters.
        if let Some((a, b)) = password_after(text, start, end, &field) {
            out.push((PASSWORD, a, b));
        } else if word == 1 {
            out.extend(code_after(text, end).map(|(a, b)| (CODE, a, b)));
        }
    }
    out
}

/// The value that the word at `start..end` introduces, if it reads as one.
fn password_after(
    text: &str,
    start: usize,
    end: usize,
    field: &Range<usize>,
) -> Option<(usize, usize)> {
    static LINK: OnceLock<Regex> = OnceLock::new();
    // The two escapes are the Ukrainian "tse", which is "is".
    let link = LINK.get_or_init(|| {
        Regex::new(
            r#"(?x)^(?:
                (?:[\ _-]\p{L}{1,20}){0,2} \\?["'`]? \s{0,3} [:=] \s{0,3}
              | \s{1,3} (?:is|was|ist|lautet|est|es|è|er|är|\x{446}\x{435}) :? \s{1,3}
              | \s{1,3} - \s{1,3}
            )(\\?)(["'`]?)"#,
        )
        .unwrap()
    });
    let rest = &text[end..];
    let link = link.captures(rest)?;
    let from = end + link.get(0)?.end();
    let after = &text[from..];
    let long = after
        .char_indices()
        .nth(LONGEST + 1)
        .map_or(after.len(), |(i, _)| i);
    let near = &after[..long];
    // In quotes it goes on to the same mark, written as the first one was,
    // whatever it has inside.
    let escaped = !link[1].is_empty();
    let in_quotes = link[2]
        .chars()
        .next()
        .and_then(|mark| {
            near.match_indices(mark)
                .find(|(i, _)| near[..*i].ends_with('\\') == escaped)
        })
        .map(|(to, _)| near[..to].trim_end_matches('\\'));
    let all_of_it = (from == field.start && !field.is_empty()).then(|| &text[field.clone()]);
    let in_quotes = all_of_it.or(in_quotes);
    let value = in_quotes.unwrap_or_else(|| {
        // A quotation mark inside a word is part of it, one after it is not.
        let to = near.char_indices().find(|(i, c)| {
            let ends_a_word = !near[i + c.len_utf8()..].starts_with(char::is_alphanumeric);
            c.is_whitespace() || *c == '"' || (matches!(c, '\'' | '`') && ends_a_word)
        });
        let value = &near[..to.map_or(near.len(), |(i, _)| i)];
        value
            .strip_suffix(['.', ',', ';', '!', '?'])
            .unwrap_or(value)
    });
    let word = letters_of(&text[start..end]);
    reads_as_a_password(value, &word, in_quotes.is_some()).then_some((from, from + value.len()))
}

/// The longest value taken for a password, in characters.
const LONGEST: usize = 128;

fn reads_as_a_password(value: &str, word: &str, in_quotes: bool) -> bool {
    static STAND_IN: OnceLock<Regex> = OnceLock::new();
    let stand_in = STAND_IN.get_or_init(|| {
        Regex::new(r"^(?:\$\w+|\$?\{.*\}|\$\(.*\)|<.*>|\[.*\]|%\w+%|\w+\(.*\))$").unwrap()
    });
    let letters = letters_of(value);
    let code = if in_quotes {
        // More words than this is a sentence about one, unless it is called a phrase.
        stand_in.is_match(value) || (word != "passphrase" && value.split_whitespace().count() > 6)
    } else {
        value.contains(['(', ')', '[', ']', '{', '}', '<', '>'])
            || value.starts_with(['$', '%'])
            || a_path_or_a_name(value)
    };
    (8..=LONGEST).contains(&value.chars().count())
        && !letters.is_empty()
        && value.contains(|c: char| c.is_ascii_digit())
        && !code
        && !value.contains("://")
        && !value.contains("***")
        && !STAND_INS.contains(&letters.as_str())
        // `self.password2`, `db_password1`: the name of one, not one.
        && !(letters.contains(word) && value.contains(['.', '_']))
}

/// Whether an unquoted value is where a file is, as in `PWD=/home/runner1`, or
/// the name of a variable, as in `config.db1_pass`.
fn a_path_or_a_name(value: &str) -> bool {
    static EITHER: OnceLock<Regex> = OnceLock::new();
    EITHER
        .get_or_init(|| {
            Regex::new(r"^(?:(?:~|\.\.?|[A-Za-z]:)?[/\\][\w./\\-]*|[a-z_]\w*(?:\.[a-z_]\w*)+)$")
                .unwrap()
        })
        .is_match(value)
}

/// The first number after `end`, if it is near and looks like a code: four to
/// eight digits, or two threes.
fn code_after(text: &str, end: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let digits_from = |at: usize| {
        bytes[at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let (at, _) = text[end..]
        .char_indices()
        .take(CODE_WITHIN + 1)
        .find(|(_, c)| c.is_ascii_digit())?;
    let start = end + at;
    let first = digits_from(start);
    let mut stop = start + first;
    if first == 3 && bytes.get(stop).is_some_and(|b| b" -".contains(b)) {
        if digits_from(stop + 1) != 3 {
            return None;
        }
        stop += 4;
    } else if !(4..=8).contains(&first) {
        return None;
    }
    let touches = |c: char| c.is_alphanumeric() || c == '_';
    let part_of_more = text[..start]
        .chars()
        .next_back()
        .is_some_and(|c| touches(c) || c == '.')
        || text[stop..].chars().next().is_some_and(touches)
        || (bytes.get(stop).is_some_and(|b| b".-/:".contains(b))
            && bytes.get(stop + 1).is_some_and(u8::is_ascii_digit));
    (!part_of_more).then_some((start, stop))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(&'static str, &str)> {
        secrets_of_people(text, &Words::new(text), 0..0)
            .into_iter()
            .map(|(kind, a, b)| (kind, &text[a..b]))
            .collect()
    }

    #[test]
    fn a_password_needs_its_word_a_link_and_a_strong_value() {
        for (text, value) in [
            (
                "The admin password is hunter2-Blue-Kettle.",
                "hunter2-Blue-Kettle",
            ),
            ("{\"password\":\"abc12345\",\"n\":1}", "abc12345"),
            ("PGPASSWORD=s3cretValue9", ""),
            ("DB_PASSWORD=s3cretValue9", "s3cretValue9"),
            ("password for prod: Sommer-2026", "Sommer-2026"),
            ("Passwort: 'Gr\u{fc}n4711x'", "Gr\u{fc}n4711x"),
            ("password - P@$$w0rd99", "P@$$w0rd99"),
            ("password: Password123!", "Password123"),
            ("password: Bob's-dog-7", "Bob's-dog-7"),
            ("password: \"blue kettle 47\", next", "blue kettle 47"),
            ("password: \"it's (blue) 47\"", "it's (blue) 47"),
            ("f('password=s3cretValue9')", "s3cretValue9"),
            ("{'dsn': 'password=s3cretValue9'}", "s3cretValue9"),
            (
                "password: \"red fox jumps over 7 dogs\"",
                "red fox jumps over 7 dogs",
            ),
            ("password: \"  s3cretValue9    \"", "  s3cretValue9    "),
            (
                "passphrase: \"one red fox jumps over the 7 lazy dogs\"",
                "one red fox jumps over the 7 lazy dogs",
            ),
            ("password = 'say \\'hi\\' 2 me'", "say \\'hi\\' 2 me"),
            ("{\\\"password\\\":\\\"abc 12345\\\"}", "abc 12345"),
            ("пароль: Kyiv2026ok", "Kyiv2026ok"),
            ("пароль це Kyiv2026ok", "Kyiv2026ok"),
        ] {
            let expected: &[_] = if value.is_empty() {
                &[]
            } else {
                &[(PASSWORD, value)]
            };
            assert_eq!(found(text), expected, "{text}");
        }
    }

    #[test]
    fn code_that_mentions_a_password_is_quiet() {
        for text in [
            "password = os.environ[\"DB_PASSWORD1\"]",
            "password=self.password2",
            "PWD=/home/runner1/work",
            "pwd: /tmp/build123/out",
            "pwd: ~/work1/stage",
            "pwd: ./work1/stage",
            "pwd: ../work1/stage",
            "pwd=C:\\work1\\stage",
            "password = config.db1_pass",
            "password = args.user.pw2",
            "password: str",
            "password: <your-password-1>",
            "password=${DB_PASS_1}",
            "password=$DB_PASS_1",
            "the password must be at least 12 characters",
            "password: ********12ab",
            "password_file: https://example.com/a1",
            "password=get_password1()",
            "password = None",
            "password: correcthorsebattery",
            "password: \"<your-password-1>\"",
            "password: \"${DB_PASS_1}\"",
            "password: \"{{ pass1 }}\"",
            "password: \"must have 8 characters and 1 digit\"",
        ] {
            assert_eq!(found(text), [], "{text}");
        }
    }

    #[test]
    fn a_one_time_code_needs_a_qualified_word() {
        for (text, code) in [
            ("Your verification code is 482913.", "482913"),
            ("OTP: 4829", "4829"),
            ("Bestätigungscode 482-913", "482-913"),
            ("code de vérification : 482 913", "482 913"),
            ("код підтвердження 482913", "482913"),
        ] {
            assert_eq!(found(text), [(CODE, code)], "{text}");
        }
    }

    #[test]
    fn error_codes_zip_codes_and_status_codes_are_quiet() {
        for text in [
            "error code 404123",
            "zip code 90210",
            "status code 2004",
            "otp 4829",
            "security code changed on 2026-12-30",
            "verification code 123456789",
            "verification code v1234",
            "verification code sent to the number that ends in 4829",
            "login code 1234.56",
        ] {
            assert_eq!(found(text), [], "{text}");
        }
    }
}
