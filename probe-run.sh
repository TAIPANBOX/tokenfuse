set +e
cargo clippy -p tokenfuse-filetext --all-targets --message-format short 2>&1 | grep -v Compiling; a=${PIPESTATUS[0]}
time cargo test -p tokenfuse-filetext --no-fail-fast; b=$?
cargo clippy -p tokenfuse-gateway --all-targets --message-format short 2>&1 | grep -v 'Compiling\|Checking'; c=${PIPESTATUS[0]}
cargo test -p tokenfuse-gateway --lib -- files:: wire:: defaults:: ; d=$?
cargo test -p tokenfuse-gateway --test it -- files_are_read beside_the_body the_bedrock_converse_door security_switches ; d=$((d+$?))
exit $((a+b+c+d))
