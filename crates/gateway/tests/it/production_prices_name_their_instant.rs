//! Invariant 156's gate, run by `cargo test` so CI holds it with the rest of
//! the suite: every production price names its instant.

#[test]
fn every_production_price_names_its_instant() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = std::process::Command::new("bash")
        .arg("scripts/production-prices-name-their-instant.sh")
        .current_dir(&root)
        .output()
        .expect("bash runs the gate");
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
