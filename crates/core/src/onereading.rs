//! One message, one reading. JSON lets an object name a member twice, and some readers
//! ignore the case of a name, so two readers of the same bytes can see two messages. What
//! this gateway judges has to be what the next reader acts on: a message that can be read
//! in two ways is one that nobody can read.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// One JSON document in UTF-8, as [`Value`] takes it, in which no object names a member
/// twice. The error says what is wrong and where, and quotes nothing.
pub fn parse(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<StrictValue>(bytes).map(|StrictValue(read)| read)
}

/// The one of `known` that a member of an object is named as but for its letter case. A
/// JSON reader that ignores case may take that member for the known one. Such readers fold
/// two letters outside ASCII too. Any other name is an unknown member, which is nobody's
/// business.
pub fn other_spelling<'k>(of: Option<&Value>, known: &[&'k str]) -> Option<&'k str> {
    fn folded(name: &str) -> impl Iterator<Item = char> + '_ {
        name.chars().map(|c| match c {
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            c => c.to_ascii_lowercase(),
        })
    }
    let mut names = of.and_then(Value::as_object)?.keys();
    names.find_map(|name| {
        let mut known = known.iter().copied();
        known.find(|k| *k != name && folded(k).eq(folded(name)))
    })
}

/// A JSON value parsed so that a member named twice is an error.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Bool(v)))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Number(v.into())))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Number(v.into())))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<StrictValue, E> {
        Number::from_f64(v)
            .map(|n| StrictValue(Value::Number(n)))
            .ok_or_else(|| E::custom("a number JSON cannot hold"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::String(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::String(v)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StrictValue, A::Error> {
        let mut out = Vec::new();
        while let Some(StrictValue(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(StrictValue(Value::Array(out)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StrictValue, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let StrictValue(v) = map.next_value()?;
            if out.insert(key, v).is_some() {
                return Err(de::Error::custom("duplicate member"));
            }
        }
        Ok(StrictValue(Value::Object(out)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Everything but a member named twice is read as [`Value`] reads it.
    #[test]
    fn a_document_is_read_as_a_value_reads_it() {
        for text in [
            r#"{"a":[1,-2,18446744073709551615,1.5,1e3,true,null,"\u00e9\n"],"b":{"a":{}},"A":[]}"#,
            "3",
            "\"a\"",
            " [ ] ",
            "",
            "{",
            "[1] 2",
            "1e999",
            r#""\ud83d""#,
        ] {
            let read = serde_json::from_str::<Value>(text).ok();
            assert_eq!(parse(text.as_bytes()).ok(), read, "{text}");
        }
        for depth in [127, 128] {
            let text = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
            assert_eq!(parse(text.as_bytes()).is_ok(), depth == 127, "{depth}");
            assert_eq!(serde_json::from_str::<Value>(&text).is_ok(), depth == 127);
        }
        assert!(parse(b"\"\xff\"").is_err());
    }

    #[test]
    fn a_member_named_twice_is_no_reading() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"[{"b":{"secret":1,"c":2,"secret":3}}]"#,
        ] {
            let why = parse(text.as_bytes()).unwrap_err().to_string();
            assert!(why.starts_with("duplicate member at line 1"), "{why}");
        }
    }

    #[test]
    fn a_known_name_has_one_spelling() {
        let known = &["system", "kind"][..];
        let found = |of: Value| other_spelling(Some(&of), known);
        for name in ["System", "SYSTEM", "\u{17f}ystem"] {
            assert_eq!(found(json!({ "system": 1, name: 2 })), Some("system"));
            assert_eq!(found(json!({ name: 2 })), Some("system"));
        }
        assert_eq!(found(json!({ "\u{212a}ind": 1 })), Some("kind"));
        for of in [
            json!({ "system": 1, "kind": 2, "systems": 3, "": 4, "s\u{131}stem": 5 }),
            json!(["System"]),
            json!("System"),
        ] {
            assert_eq!(found(of), None);
        }
        assert_eq!(other_spelling(None, known), None);
    }
}
