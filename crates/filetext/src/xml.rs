//! XML that can be read in one way: UTF-8, well formed, with no document type and so with no
//! entities of its own.
use crate::{take, Left, Limits, Why};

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
            let is_it = match first.to_ascii_lowercase().as_str() {
                "utf-8" => true,
                "us-ascii" => text.is_ascii(),
                _ => false,
            };
            if !is_it {
                return Err(Why::Xml);
            }
        }
    }
    Ok(text)
}

pub(crate) fn parsed<'a>(
    text: &'a str,
    limits: &Limits,
    left: &mut Left,
) -> Result<roxmltree::Document<'a>, Why> {
    is_within(text, limits, left)?;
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

/// Whether elements nest no deeper than is allowed, and what their names cost. The parser
/// compares each attribute of an element with every other, looks each name up among the
/// prefixes that are bound, and gives an element that binds one a list of all around it.
/// This is asked before it sees the text, and nothing else is: what is no XML is for the
/// parser to refuse.
fn is_within(text: &str, limits: &Limits, left: &mut Left) -> Result<(), Why> {
    // How many prefixes are bound within each element that is open.
    let mut open: Vec<usize> = Vec::new();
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
        let ends = ends.ok_or(Why::Xml)?;
        take(&mut left.names, attributes.saturating_mul(attributes))?;
        if from.starts_with('/') {
            open.pop();
        } else {
            let tag = from.get(..ends).ok_or(Why::Xml)?;
            let binds = tag.matches("xmlns").count();
            let bound = open.last().copied().unwrap_or(0).saturating_add(binds);
            let names = attributes.saturating_add(1);
            let times = if binds > 0 { bound.max(names) } else { names };
            take(&mut left.names, bound.saturating_mul(times))?;
            if before != '/' {
                open.push(bound);
            }
            if open.len() > limits.depth {
                return Err(Why::TooLarge);
            }
        }
        rest = from.get(ends..).ok_or(Why::Xml)?;
    }
    Ok(())
}
