python3 - <<"P"
p="crates/filetext/src/package.rs"; s=open(p).read()
for a in ("Some(Kind::Sheet)","Some(Kind::Slides)"):
    assert s.count(a)==1; s=s.replace(a,"None")
open(p,"w").write(s)
P
set +e
cargo clippy -p tokenfuse-filetext --all-targets --message-format short 2>&1 | grep -v Compiling; a=${PIPESTATUS[0]}
time cargo test -p tokenfuse-filetext --no-fail-fast; b=$?
exit $((a+b))
