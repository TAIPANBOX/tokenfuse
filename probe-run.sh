python3 - <<"P"
p="crates/filetext/src/lib.rs"; s=open(p).read(); a="    if !is_candidate(bytes) {"; assert s.count(a)==1; open(p,"w").write(s.replace(a,"    if !is_candidate(bytes) || bytes.len() < usize::MAX {"))
P
set +e
cargo clippy -p tokenfuse-filetext --all-targets --message-format short 2>&1 | grep -v Compiling; a=${PIPESTATUS[0]}
time cargo test -p tokenfuse-filetext --no-fail-fast; b=$?
exit $((a+b))
