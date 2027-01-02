//! XML that can be read in one way: UTF-8, well formed, with no document type and so with no
//! entities of its own.
use crate::{Limits, Why};

/// The text of a part, when it is UTF-8 and says nothing else.
pub(crate) fn text(bytes: &[u8]) -> Result<&str, Why> {
    let text = std::str::from_utf8(bytes).map_err(|_| Why::Xml)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some((says, _)) = text
        .strip_prefix("<?xml")
        .and_then(|rest| rest.split_once("?>"))
    {
        if let Some((_, named)) = says.split_once("encoding") {
            let named = named.trim_start().strip_prefix('=').ok_or(Why::Xml)?;
            let named = named.trim().trim_matches(['"', '\'']);
            let first = named.split(['"', '\'', ' ']).next().unwrap_or_default();
            if !["utf-8", "us-ascii"].contains(&first.to_ascii_lowercase().as_str()) {
                return Err(Why::Xml);
            }
        }
    }
    Ok(text)
}

pub(crate) fn parsed<'a>(
    text: &'a str,
    limits: &Limits,
) -> Result<roxmltree::Document<'a>, Why> {
    is_within(text, limits)?;
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: limits.nodes,
        ..Default::default()
    };
    roxmltree::Document::parse_with_options(text, options).map_err(|why| match why {
        roxmltree::Error::NodesLimitReached => Why::TooLarge,
        _ => Why::Xml,
    })
}

/// Whether elements nest no deeper and have no more attributes than is allowed. This is asked
/// before the parser sees the text, and it asks nothing else: what is no XML is for the
/// parser to refuse.
fn is_within(text: &str, limits: &Limits) -> Result<(), Why> {
    let mut depth = 0_usize;
    let mut rest = text;
    while let Some((_, from)) = rest.split_once('<') {
        let skipped = [("!--", "-->"), ("![CDATA[", "]]>"), ("?", "?>")]
            .iter()
            .find_map(|(begins, ends)| Some((from.strip_prefix(begins)?, ends)));
        if let Some((inside, ends)) = skipped {
            rest = inside.split_once(ends).ok_or(Why::Xml)?.1;
            continue;
        }
        let mut quoted = None;
        let mut attributes = 0_usize;
        let mut before = ' ';
        let mut ends = None;
        for (at, c) in from.char_indices() {
            match (quoted, c) {
                (None, '"' | '\'') => {
                    quoted = Some(c);
                    attributes = attributes.saturating_add(1);
                }
                (None, '>') => {
                    ends = Some(at);
                    break;
                }
                (Some(mark), _) if mark == c => quoted = None,
                _ => {}
            }
            before = c;
        }
        if attributes > limits.attributes {
            return Err(Why::TooLarge);
        }
        if from.starts_with('/') {
            depth = depth.saturating_sub(1);
        } else if before != '/' {
            depth = depth.saturating_add(1);
        }
        if depth > limits.depth {
            return Err(Why::TooLarge);
        }
        let ends = ends.ok_or(Why::Xml)?;
        rest = from.get(ends..).ok_or(Why::Xml)?;
    }
    Ok(())
}
