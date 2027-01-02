//! Read the files that are named and write what came of each: a line of JSON with the name,
//! what stood in the way or what it has of pictures, and every text that was read.
//!
//! `cargo run -p tokenfuse-filetext --example read -- a.docx b.docx`
use tokenfuse_filetext::{read, Left, Limits, Outcome};

/// A text as JSON writes it.
fn quoted(text: &str) -> String {
    let mut all = String::from("\"");
    for letter in text.chars() {
        match letter {
            '"' | '\\' => all.extend(['\\', letter]),
            letter if letter < ' ' => all += &format!("\\u{:04x}", u32::from(letter)),
            letter => all.push(letter),
        }
    }
    all.push('"');
    all
}

fn main() -> std::io::Result<()> {
    for name in std::env::args().skip(1) {
        let bytes = std::fs::read(&name)?;
        let began = std::time::Instant::now();
        let outcome = read(&bytes, &Limits::default(), &mut Left::default());
        let took = began.elapsed().as_micros();
        let (came, texts) = match outcome {
            Outcome::Unread(why) => (format!("{why:?}"), Vec::new()),
            Outcome::Read {
                texts, pictures, ..
            } => (format!("read, pictures: {pictures:?}"), texts),
        };
        let texts: Vec<String> = texts.iter().map(|text| quoted(text)).collect();
        println!(
            "{{\"name\":{},\"came\":{},\"took_us\":{took},\"size\":{},\"texts\":[{}]}}",
            quoted(&name),
            quoted(&came),
            bytes.len(),
            texts.join(",")
        );
    }
    Ok(())
}
