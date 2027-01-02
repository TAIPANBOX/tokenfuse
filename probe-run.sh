set +e
cargo clippy -p tokenfuse-filetext --all-targets --message-format short 2>&1 | grep -v Compiling; a=${PIPESTATUS[0]}
time cargo test -p tokenfuse-filetext --no-fail-fast; b=$?
exit $((a+b))
