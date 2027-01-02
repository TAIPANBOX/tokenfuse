set -e
cargo test -p tokenfuse-gateway --test it -- beside_the_body the_bedrock_converse_door
cargo test -p tokenfuse-gateway --lib wire::
cargo clippy -p tokenfuse-gateway --all-targets
