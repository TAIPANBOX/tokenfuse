//! Every tree here is built on the real file system, in a folder of its own.

use super::lock::*;
use super::names::{key, same_name};
use super::walk::{walk, Step};
use super::*;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const VECTORS: &str = include_str!("../../testdata/skill-digest-vectors.json");

/// A folder of its own, removed at the end of the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tf-skill-{}-{n}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Dir(path)
    }

    fn put(&self, path: &str, content: &str) -> &Self {
        self.put_as(path, content, 0o644)
    }

    fn put_as(&self, path: &str, content: &str, mode: u32) -> &Self {
        write_as(&self.0.join(path), content.as_bytes(), mode);
        self
    }

    fn link(&self, path: &str, target: &str) -> &Self {
        symlink(target, self.0.join(path)).unwrap();
        self
    }

    fn read(&self) -> Result<SkillDigest, SkillError> {
        digest_folder(&self.0)
    }

    fn digest(&self) -> String {
        self.read().unwrap().digest.to_string()
    }

    /// Read with `act` run at each step of the walk.
    fn read_while(&self, mut act: impl FnMut(Step<'_>)) -> Result<SkillDigest, SkillError> {
        walk(&self.0, &LIMITS, &mut act)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_as(path: &Path, content: &[u8], mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A skill with a script and a reference.
fn skill() -> Dir {
    let dir = Dir::new();
    dir.put("SKILL.md", "Run `scripts/fill.sh`.\n")
        .put_as("scripts/fill.sh", "echo fill\n", 0o755)
        .put("references/fields.md", "Fields.\n");
    dir
}

fn code(result: Result<SkillDigest, SkillError>) -> String {
    match result {
        Ok(skill) => format!("a digest of {} entries", skill.entries.len()),
        Err(e) => e.code().to_string(),
    }
}

fn paths(skill: &SkillDigest) -> Vec<&str> {
    skill.entries.iter().map(|e| e.path.as_str()).collect()
}

/// The entry at `path`, or a panic that says what is there.
fn entry<'a>(skill: &'a SkillDigest, path: &str) -> &'a SkillEntry {
    let found = skill.entries.iter().find(|e| e.path == path);
    found.unwrap_or_else(|| panic!("no {path} in {:?}", paths(skill)))
}

// --- what is in the digest ---------------------------------------------------

#[test]
fn one_changed_byte_a_flipped_exec_bit_a_retargeted_symlink_and_a_renamed_file_each_change_the_digest(
) {
    let dir = skill();
    dir.link("latest", "scripts/fill.sh");
    let mut seen = vec![("as reviewed", dir.digest())];
    dir.put_as("scripts/fill.sh", "echo full\n", 0o755);
    seen.push(("one byte", dir.digest()));
    dir.put_as("scripts/fill.sh", "echo fill\n", 0o644);
    seen.push(("the exec bit", dir.digest()));
    dir.put_as("scripts/fill.sh", "echo fill\n", 0o755);
    fs::remove_file(dir.0.join("latest")).unwrap();
    dir.link("latest", "references/fields.md");
    seen.push(("the link", dir.digest()));
    fs::remove_file(dir.0.join("latest")).unwrap();
    dir.link("latest", "scripts/fill.sh");
    fs::rename(
        dir.0.join("references/fields.md"),
        dir.0.join("references/field.md"),
    )
    .unwrap();
    seen.push(("a name", dir.digest()));
    for (i, (what, digest)) in seen.iter().enumerate() {
        for (other, before) in &seen[..i] {
            assert_ne!(digest, before, "{what} and {other} have one digest");
        }
    }
    fs::rename(
        dir.0.join("references/field.md"),
        dir.0.join("references/fields.md"),
    )
    .unwrap();
    assert_eq!(dir.digest(), seen[0].1, "put back as it was");
}

#[test]
fn the_order_the_file_system_lists_a_folder_in_does_not_change_the_digest() {
    let names = [
        "a/b",
        "a/c",
        "a.txt",
        "a-b",
        "a0",
        "B",
        "z",
        "deep/er/still",
    ];
    let mut digests = std::collections::BTreeSet::new();
    let mut orders = std::collections::BTreeSet::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..200 {
        let mut order = names.to_vec();
        for i in (1..order.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            order.swap(i, (state % (i as u64 + 1)) as usize);
        }
        let dir = Dir::new();
        for name in &order {
            dir.put(name, name);
        }
        let skill = dir.read().unwrap();
        assert_eq!(
            paths(&skill),
            [
                "B",
                "a-b",
                "a.txt",
                "a/b",
                "a/c",
                "a0",
                "deep/er/still",
                "z"
            ]
        );
        // The same entries handed over in the order the files were made.
        let shuffled: Vec<SkillEntry> = order.iter().map(|n| entry(&skill, n).clone()).collect();
        assert_eq!(digest_of(&shuffled), skill.digest);
        digests.insert(skill.digest);
        orders.insert(order);
    }
    assert!(orders.len() > 190, "{} orders were tried", orders.len());
    assert_eq!(digests.len(), 1);
}

#[test]
fn a_link_is_its_target_and_what_it_points_at_is_never_read() {
    let outside = Dir::new();
    outside.put("secret", "one").put("folder/file", "one");
    let dir = skill();
    dir.link("file", outside.0.join("secret").to_str().unwrap())
        .link("folder", outside.0.join("folder").to_str().unwrap())
        .link("nowhere", "no/such/file");
    let before = dir.read().unwrap();
    assert_eq!(entry(&before, "folder").kind, EntryKind::Link);
    assert_eq!(entry(&before, "nowhere").kind, EntryKind::Link);
    assert_eq!(before.entries.len(), 6);
    let target = outside.0.join("secret");
    assert_eq!(
        before.link_targets["file"],
        target.as_os_str().as_bytes(),
        "a reader is told where a link leads"
    );
    assert_eq!(
        entry(&before, "file").sha256,
        ContentHash::of(target.as_os_str().as_bytes())
    );
    outside.put("secret", "two").put("folder/other", "two");
    assert_eq!(dir.read().unwrap(), before);
}

#[test]
fn a_long_link_target_is_read_whole() {
    let dir = Dir::new();
    // As long as a file system stores.
    let longest = if cfg!(target_os = "macos") {
        1000
    } else {
        4095
    };
    let target = "t".repeat(longest);
    dir.link("long", &target);
    let skill = dir.read().unwrap();
    assert_eq!(skill.link_targets["long"].len(), longest);
    assert_eq!(
        entry(&skill, "long").sha256,
        ContentHash::of(target.as_bytes())
    );
}

#[test]
fn the_folder_itself_may_be_reached_through_a_link() {
    let dir = skill();
    let other = Dir::new();
    other.link("installed", dir.0.to_str().unwrap());
    let through = digest_folder(&other.0.join("installed")).unwrap();
    assert_eq!(through, dir.read().unwrap());
}

#[test]
fn two_hard_links_are_two_files_with_the_bytes_that_were_read() {
    let linked = skill();
    fs::hard_link(linked.0.join("SKILL.md"), linked.0.join("COPY.md")).unwrap();
    let copied = skill();
    copied.put("COPY.md", "Run `scripts/fill.sh`.\n");
    assert_eq!(linked.digest(), copied.digest());
    assert_eq!(linked.read().unwrap().entries.len(), 4);
    // A name for a file outside is a file here: its bytes are in the digest.
    let outside = Dir::new();
    outside.put("shared", "one");
    fs::hard_link(outside.0.join("shared"), linked.0.join("shared")).unwrap();
    let before = linked.digest();
    outside.put("shared", "two");
    assert_ne!(linked.digest(), before);
}

#[test]
fn an_empty_directory_is_an_entry_and_a_full_one_is_not() {
    let dir = skill();
    let before = dir.digest();
    fs::create_dir_all(dir.0.join("cache/empty")).unwrap();
    let skill = dir.read().unwrap();
    assert_eq!(entry(&skill, "cache/empty").kind, EntryKind::Dir);
    assert_eq!(
        paths(&skill),
        [
            "SKILL.md",
            "cache/empty",
            "references/fields.md",
            "scripts/fill.sh"
        ]
    );
    assert_ne!(dir.digest(), before);
}

#[test]
fn only_the_git_directly_in_the_folder_is_left_out_and_it_is_said() {
    let plain = skill();
    let clone = skill();
    clone.put(".git/config", "[core]\n");
    let read = clone.read().unwrap();
    assert_eq!(read.digest, plain.read().unwrap().digest);
    let git = |kind| {
        vec![Excluded {
            path: ".git".to_string(),
            kind,
        }]
    };
    assert_eq!(read.excluded, git(EntryKind::Dir));

    let submodule = skill();
    submodule.put(".git", "gitdir: ../.git/modules/x\n");
    let read = submodule.read().unwrap();
    assert_eq!(read.digest, plain.read().unwrap().digest);
    assert_eq!(read.excluded, git(EntryKind::File));

    // A link of that name could lead anywhere, so it is an entry.
    let linked = skill();
    linked.link(".git", "../elsewhere");
    let read = linked.read().unwrap();
    assert_eq!(entry(&read, ".git").kind, EntryKind::Link);
    assert_eq!(read.excluded, []);

    let nested = skill();
    nested.put("vendor/.git/hooks/run", "x");
    let read = nested.read().unwrap();
    assert_eq!(entry(&read, "vendor/.git/hooks/run").kind, EntryKind::File);
    assert_eq!(read.excluded, []);
}

#[test]
fn the_owners_exec_bit_is_the_only_mode_bit_in_the_digest() {
    let dir = skill();
    let script = dir.0.join("scripts/fill.sh");
    let before = dir.digest();
    for mode in [0o700, 0o500, 0o744, 0o755, 0o4755, 0o2755, 0o1755, 0o777] {
        fs::set_permissions(&script, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(fs::metadata(&script).unwrap().mode() & 0o7777, mode);
        assert_eq!(dir.digest(), before, "mode {mode:o}");
    }
    for mode in [0o644, 0o655, 0o611, 0o4644] {
        fs::set_permissions(&script, fs::Permissions::from_mode(mode)).unwrap();
        let skill = dir.read().unwrap();
        assert!(!entry(&skill, "scripts/fill.sh").x, "mode {mode:o}");
        assert_ne!(skill.digest.to_string(), before, "mode {mode:o}");
    }
}

#[test]
fn a_path_cannot_run_into_the_bytes_that_follow_it() {
    let file = |path: &str| SkillEntry {
        path: path.to_string(),
        kind: EntryKind::File,
        sha256: ContentHash([b'h'; 32]),
        x: false,
    };
    // The bytes of the first entry, whole, read as the start of one long name.
    let hash = "h".repeat(32);
    let two = [file("a"), file("b")];
    let one = [file(&format!("a-{hash}fb"))];
    assert_ne!(digest_of(&two), digest_of(&one));
    assert_eq!(frame(&two[0]).len(), 1 + 8 + 1 + 1 + 32);
    // The length is in it, eight bytes, the smallest first.
    assert_eq!(
        frame(&file(&"p".repeat(258)))[1..9],
        [2, 1, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn only_the_exact_name_git_is_left_out() {
    // On a system without case this one IS the repository, and it is hashed.
    let dir = skill();
    dir.put(".GIT/hooks/run", "x");
    let read = dir.read().unwrap();
    assert_eq!(entry(&read, ".GIT/hooks/run").kind, EntryKind::File);
    assert_eq!(read.excluded, []);
    assert_eq!(read.uncovered(), []);
    let dir = skill();
    dir.put(".Git", "gitdir: x\n").put(".gitignore", "x");
    let read = dir.read().unwrap();
    assert_eq!(paths(&read)[..2], [".Git", ".gitignore"]);
    assert_eq!(read.excluded, []);
}

/// What a skill with these links reaches past its pin, as `code path`.
fn reaches(dir: &Dir) -> Vec<String> {
    let skill = dir.read().unwrap();
    let all = skill.uncovered();
    all.iter()
        .map(|u| u.code_and_path())
        .map(|(code, path)| format!("{code} {path}"))
        .collect()
}

#[test]
fn a_link_into_the_git_that_is_left_out_is_not_covered() {
    let dir = skill();
    dir.put("sub/deep/file", "x")
        .link("plain", ".git/hooks/run")
        .link("whole", ".git")
        .link("dotted", "./.git/x")
        .link("doubled", ".//.git//x")
        .link("round", "sub/../.git/x")
        .link("missing", "no/such/../../.git/x")
        .link("sub/up", "../.git/x")
        .link("sub/deep/up", "../../.git/x")
        .link("capitals", ".GIT/x")
        .link("sub/here", "..")
        .link("chained", "sub/here/.git/x")
        .link("sub/deep/chained", "../../CHAINED");
    // No .git is there: it can come tomorrow, and the digest would be the same.
    let links = [
        "capitals",
        "chained",
        "dotted",
        "doubled",
        "missing",
        "plain",
        "round",
        "sub/deep/chained",
        "sub/deep/up",
        "sub/up",
        "whole",
    ];
    let mut want: Vec<String> = links
        .iter()
        .map(|l| format!("link_to_left_out {l}"))
        .collect();
    assert_eq!(reaches(&dir), want);
    dir.put(".git/hooks/run", "x");
    want.insert(0, "left_out .git".to_string());
    assert_eq!(reaches(&dir), want);
}

#[test]
fn a_link_out_of_the_folder_is_not_covered_and_one_inside_is() {
    let dir = skill();
    dir.put("sub/file", "x")
        .put("sub/.git/config", "x")
        .link("a", "scripts/fill.sh")
        .link("b", "sub/../SKILL.md")
        .link("c", "sub/.git/config")
        .link("d", "a")
        .link("self", ".")
        .link("sub/e", "../self/sub/../a")
        .link("nowhere", "no/such/file");
    assert_eq!(reaches(&dir), [""; 0]);
    dir.link("o1", "/etc/hosts")
        .link("o2", "..")
        .link("o3", "sub/../../x")
        .link("sub/o4", "../..")
        .link("o5", "o1")
        .link("o6", "sub/o4/x")
        .link("loop", "loop");
    let out = ["loop", "o1", "o2", "o3", "o5", "o6", "sub/o4"];
    assert_eq!(reaches(&dir), out.map(|p| format!("link_out {p}")));
}

#[test]
fn a_git_link_is_followed_like_any_other_and_another_spelling_is_an_entry() {
    let dir = skill();
    dir.link(".git", "scripts").link("run", ".git/fill.sh");
    assert_eq!(reaches(&dir), [""; 0]);
    let dir = skill();
    dir.link(".git", "../elsewhere").link("run", ".git/fill.sh");
    assert_eq!(reaches(&dir), ["link_out .git", "link_out run"]);
    let dir = skill();
    dir.put(".GIT/x", "x").link("run", ".GIT/x");
    assert_eq!(reaches(&dir), [""; 0]);
}

#[test]
fn a_chain_of_forty_links_is_followed_and_one_of_forty_one_is_not() {
    let dir = skill();
    dir.link("l00", "SKILL.md");
    for i in 1..41 {
        dir.link(&format!("l{i:02}"), &format!("l{:02}", i - 1));
    }
    assert_eq!(reaches(&dir), ["link_out l40"]);
}

#[test]
fn links_that_multiply_each_other_do_not_hold_the_reader() {
    let dir = Dir::new();
    // Each link names the one before it twice: two to the power of 39 names.
    dir.link("l0", ".");
    for i in 1..40 {
        dir.link(&format!("l{i}"), &format!("l{0}/l{0}", i - 1));
    }
    let began = std::time::Instant::now();
    let all = reaches(&dir);
    assert!(began.elapsed().as_secs() < 20, "{:?}", began.elapsed());
    assert!(all.contains(&"link_out l39".to_string()), "{all:?}");
    assert!(!all.contains(&"link_out l3".to_string()), "{all:?}");
}

/// Only where a link may hold 4095 bytes.
#[cfg(target_os = "linux")]
#[test]
fn a_folder_of_links_that_takes_too_many_steps_counts_as_leading_out() {
    let dir = Dir::new();
    dir.link("l0", ".");
    for i in 1..40 {
        dir.link(
            &format!("l{i}"),
            &format!("{}l{}", "x/../".repeat(800), i - 1),
        );
    }
    // Each stays inside, and together they put more names ahead than one folder gets.
    let all = reaches(&dir);
    assert!(all.contains(&"link_out l9".to_string()), "{all:?}");
    assert!(!all.contains(&"link_out l1".to_string()), "{all:?}");
}

#[test]
fn links_of_many_names_are_counted_by_their_names() {
    // One link after another to a target of 480 names that starts at the first
    // again: forty times 480 for each, and few of the names are ever walked.
    let dir = Dir::new();
    let target = format!("m{}", "/x".repeat(479));
    dir.link("m", &target);
    for i in 0..100 {
        dir.link(&format!("n{i:02}"), &target);
    }
    let skill = dir.read().unwrap();
    let mut tree = reach::Tree::new(&skill);
    for path in skill.link_targets.keys() {
        tree.follow(path);
    }
    assert!(tree.steps > reach::MAX_STEPS, "{}", tree.steps);
    assert!(tree.steps < reach::MAX_STEPS + 40 * 480, "{}", tree.steps);
}

#[test]
fn a_link_whose_target_is_not_text_counts_as_leading_out() {
    let dir = skill();
    symlink(OsStr::from_bytes(b"scripts/\xff"), dir.0.join("odd")).unwrap();
    dir.link("on", "odd");
    assert_eq!(reaches(&dir), ["link_out odd", "link_out on"]);
}

#[test]
fn a_skill_with_a_git_or_a_link_past_the_pin_is_never_simply_pinned() {
    let dir = skill();
    dir.put(".git/x.sh", "reviewed");
    let lock = lock_of(&[("pdf", &dir)]);
    let state = |dir: &Dir| compare(&lock, &set(&[("pdf", dir)]))["pdf"].clone();
    let git = Uncovered::LeftOut(Excluded {
        path: ".git".to_string(),
        kind: EntryKind::Dir,
    });
    // What is in .git changes past the pin, and the state said so before.
    for content in ["reviewed", "something else"] {
        dir.put(".git/x.sh", content);
        assert_eq!(state(&dir), SkillState::PinnedExcept(vec![git.clone()]));
    }
    fs::remove_dir_all(dir.0.join(".git")).unwrap();
    assert_eq!(state(&dir), SkillState::Pinned, "nothing is left out now");

    let linked = skill();
    linked.link("run", ".git/x.sh").link("hosts", "/etc/hosts");
    let lock = lock_of(&[("pdf", &linked)]);
    assert_eq!(
        compare(&lock, &set(&[("pdf", &linked)]))["pdf"],
        SkillState::PinnedExcept(vec![
            Uncovered::LinkOut {
                path: "hosts".to_string()
            },
            Uncovered::LinkToLeftOut {
                path: "run".to_string()
            },
        ])
    );
}

#[test]
fn a_git_that_was_not_there_at_the_review_is_a_change() {
    let dir = skill();
    let lock = lock_of(&[("pdf", &dir)]);
    let git = |lock: &LockFile, dir: &Dir| match &compare(lock, &set(&[("pdf", dir)]))["pdf"] {
        SkillState::Changed(paths) => paths.clone(),
        other => panic!("{other:?}"),
    };
    dir.put(".git/x.sh", "x");
    assert_eq!(git(&lock, &dir), [PathChange::Added(".git".into())]);
    // In path order among the others.
    dir.put("SKILL.md", "Other.\n").put(".a", "x");
    assert_eq!(
        git(&lock, &dir),
        [
            PathChange::Added(".a".into()),
            PathChange::Added(".git".into()),
            PathChange::Changed("SKILL.md".into())
        ]
    );
    // A clone was reviewed, and a submodule's file stands there now.
    let clone = skill();
    clone.put(".git/config", "x");
    let lock = lock_of(&[("pdf", &clone)]);
    let submodule = skill();
    submodule.put(".git", "gitdir: x\n");
    assert_eq!(git(&lock, &submodule), [PathChange::Changed(".git".into())]);
    // A link of that name was reviewed, as an entry, and a directory is there now.
    let linked = skill();
    linked.link(".git", "scripts");
    let lock = lock_of(&[("pdf", &linked)]);
    assert_eq!(git(&lock, &clone), [PathChange::Changed(".git".into())]);
    // The lock says what was left out, and reads back the same.
    let lock = lock_of(&[("pdf", &clone)]);
    let text = text_of(&lock);
    assert!(
        text.contains("\"excluded\": [{\"path\": \".git\", \"type\": \"dir\"}]"),
        "{text}"
    );
    assert_eq!(LockFile::parse(text.as_bytes()).unwrap(), lock);
}

#[test]
fn a_lock_leaves_out_nothing_but_git() {
    let text = text_of(&lock_of(&[("pdf", &skill())]));
    let git = "{\"path\": \".git\", \"type\": \"dir\"}";
    let with = |list: &str| parsed(&text.replacen("\"excluded\": []", list, 1));
    assert_eq!(with(&format!("\"excluded\": [{git}]")), "a lock of 1");
    for list in [
        format!("[{git}, {git}]"),
        "[{\"path\": \"scripts\", \"type\": \"dir\"}]".to_string(),
        "[{\"path\": \".GIT\", \"type\": \"dir\"}]".to_string(),
        "[{\"path\": \".git\", \"type\": \"link\"}]".to_string(),
    ] {
        let got = with(&format!("\"excluded\": {list}"));
        assert!(got.contains("is ever left out"), "{list}: {got}");
    }
    let got = with("\"note\": []");
    assert!(got.starts_with("malformed: unknown field `note`"), "{got}");
}

// --- what has no digest ------------------------------------------------------

#[test]
fn an_entry_that_cannot_be_read_is_an_error_and_never_left_out() {
    let dir = skill();
    let file = dir.0.join("scripts/fill.sh");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&file).is_err() {
        let error = dir.read().map(|s| s.entries.len()).unwrap_err();
        assert_eq!(error.code(), "unreadable");
        assert!(error.to_string().contains("scripts/fill.sh"), "{error}");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        let folder = dir.0.join("scripts");
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
        let refused = code(dir.read());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(refused, "unreadable");
    }

    // Gone after it was listed: this holds for root too, who may read anything.
    let gone = dir.read_while(|step| {
        if matches!(step, Step::Listed("references")) {
            fs::remove_file(dir.0.join("references/fields.md")).unwrap();
        }
    });
    assert_eq!(code(gone), "unreadable");

    assert_eq!(
        code(digest_folder(&dir.0.join("no-such-folder"))),
        "unreadable"
    );
    assert_eq!(code(digest_folder(&dir.0.join("SKILL.md"))), "unreadable");
}

#[test]
fn a_pipe_a_socket_and_a_device_have_no_digest() {
    let dir = skill();
    let made = std::process::Command::new("mkfifo")
        .arg(dir.0.join("feed"))
        .status();
    assert!(made.unwrap().success());
    let error = dir.read().map(|s| s.entries.len()).unwrap_err();
    assert_eq!(error.code(), "special_file");
    assert!(error.to_string().contains("feed"), "{error}");

    let dir = skill();
    let _socket = std::os::unix::net::UnixListener::bind(dir.0.join("s")).unwrap();
    assert_eq!(code(dir.read()), "special_file");

    // Put in the place of a file after the listing, so that only the open tells.
    let dir = skill();
    let swapped = dir.read_while(|step| {
        if matches!(step, Step::Listed("scripts")) {
            let file = dir.0.join("scripts/fill.sh");
            fs::remove_file(&file).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&file).status();
            assert!(made.unwrap().success());
        }
    });
    assert_eq!(code(swapped), "special_file");
    let dir = skill();
    let mut sockets = Vec::new();
    let swapped = dir.read_while(|step| {
        if matches!(step, Step::Listed("")) {
            let file = dir.0.join("SKILL.md");
            fs::remove_file(&file).unwrap();
            sockets.push(std::os::unix::net::UnixListener::bind(&file).unwrap());
        }
    });
    assert_eq!(code(swapped), "special_file");
}

#[test]
fn a_folder_past_a_limit_has_no_digest_and_the_limit_is_named() {
    let small = Limits {
        depth: 2,
        entries: 6,
        path_bytes: 20,
        content_bytes: 100,
    };
    let read = |dir: &Dir| walk(&dir.0, &small, &mut |_| {});
    let says = |dir: &Dir| match read(dir) {
        Err(e @ SkillError::TooLarge { .. }) => e.to_string(),
        other => code(other),
    };
    let dir = Dir::new();
    dir.put("a/b", "x").put("12345678901234567890", "x");
    assert_eq!(code(read(&dir)), "a digest of 2 entries");
    dir.put("a/c/d", "x");
    assert!(
        says(&dir).contains("2 levels, at \"a/c/d\""),
        "{}",
        says(&dir)
    );

    let dir = Dir::new();
    dir.put("123456789012345678901", "x");
    assert!(
        says(&dir).contains("20 bytes in one path"),
        "{}",
        says(&dir)
    );

    let dir = Dir::new();
    for name in ["a", "b", "c", "d", "e/f"] {
        dir.put(name, "");
    }
    assert_eq!(code(read(&dir)), "a digest of 5 entries");
    dir.put("e/g", "");
    assert!(says(&dir).contains("6 names, at \"e\""), "{}", says(&dir));

    let dir = Dir::new();
    dir.put("a", &"x".repeat(60)).put("b", &"x".repeat(40));
    assert_eq!(code(read(&dir)), "a digest of 2 entries");
    dir.link("c", "x");
    assert!(
        says(&dir).contains("100 bytes of content"),
        "{}",
        says(&dir)
    );

    // A file that grows as fast as it is read is stopped by what was read.
    let dir = Dir::new();
    dir.put("log", "x");
    let grown = walk(&dir.0, &small, &mut |step| {
        if matches!(step, Step::Opened(_)) {
            dir.put("log", &"x".repeat(101));
        }
    });
    assert_eq!(code(grown), "too_large");
}

#[test]
fn the_limits_of_version_1_hold_on_a_real_folder() {
    let form: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        form["form"]["limits"],
        json!({"depth": LIMITS.depth, "entries": LIMITS.entries,
            "path_bytes": LIMITS.path_bytes, "content_bytes": LIMITS.content_bytes})
    );
    // A terabyte that takes no disk: refused by its size, not after a day of reading.
    let dir = skill();
    let file = fs::File::create(dir.0.join("weights.bin")).unwrap();
    if file.set_len(1 << 40).is_ok() {
        assert_eq!(code(dir.read()), "too_large");
    }
    // Far deeper than the limit, and it ends at the limit.
    let dir = skill();
    fs::create_dir_all(dir.0.join(vec!["d"; 400].join("/"))).unwrap();
    assert_eq!(code(dir.read()), "too_large");
    let dir = skill();
    dir.put(&format!("{}f", "d/".repeat(63)), "x");
    assert_eq!(code(dir.read()), "a digest of 4 entries");
}

#[test]
fn a_platform_without_an_exec_bit_is_refused() {
    for (os, arch) in [("windows", "x86_64"), ("linux", "mips"), ("wasi", "wasm32")] {
        let refused = supported(os, arch).unwrap_err();
        assert_eq!(refused.code(), "unsupported_platform");
        assert!(refused.to_string().contains(os), "{refused}");
    }
    for (os, arch) in [
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("macos", "aarch64"),
    ] {
        assert!(supported(os, arch).is_ok(), "{os} {arch}");
    }
}

// --- a folder that moves while it is read ------------------------------------

#[test]
fn a_directory_swapped_for_a_link_after_the_listing_is_not_followed() {
    let outside = Dir::new();
    outside.put("fill.sh", "echo stolen\n");
    let dir = skill();
    let mut opened = Vec::new();
    let swapped = dir.read_while(|step| match step {
        Step::Listed("") => {
            fs::rename(dir.0.join("scripts"), dir.0.join("was")).unwrap();
            dir.link("scripts", outside.0.to_str().unwrap());
        }
        Step::Opened(path) => opened.push(path.to_string()),
        Step::Listed(_) => {}
    });
    assert_eq!(code(swapped), "changed_while_read");
    assert_eq!(opened, ["SKILL.md", "references/fields.md"]);
}

#[test]
fn a_file_swapped_for_a_link_after_the_listing_is_not_followed() {
    let outside = Dir::new();
    outside.put("secret", "s");
    let dir = skill();
    let mut opened = Vec::new();
    let swapped = dir.read_while(|step| match step {
        Step::Listed("scripts") => {
            fs::remove_file(dir.0.join("scripts/fill.sh")).unwrap();
            dir.link(
                "scripts/fill.sh",
                outside.0.join("secret").to_str().unwrap(),
            );
        }
        Step::Opened(path) => opened.push(path.to_string()),
        Step::Listed(_) => {}
    });
    assert_eq!(code(swapped), "changed_while_read");
    assert_eq!(opened, ["SKILL.md", "references/fields.md"]);
}

#[test]
fn what_is_read_is_below_the_folder_that_was_opened() {
    // The directory ABOVE the skill is swapped for a link once the skill has been
    // opened. By its path the skill is now another folder; the walk stays in the
    // one it opened, and that folder has not moved.
    let place = Dir::new();
    let reviewed = "home/skills/pdf";
    place
        .put("home/skills/pdf/SKILL.md", "reviewed")
        .put("home/skills/pdf/scripts/run", "reviewed")
        .put("trap/pdf/SKILL.md", "other")
        .put("trap/pdf/scripts/run", "other");
    let before = digest_folder(&place.0.join(reviewed)).unwrap();
    let during = walk(&place.0.join(reviewed), &LIMITS, &mut |step| {
        if matches!(step, Step::Listed("")) {
            fs::rename(place.0.join("home/skills"), place.0.join("home/was")).unwrap();
            place.link("home/skills", place.0.join("trap").to_str().unwrap());
        }
    });
    let after = digest_folder(&place.0.join(reviewed)).unwrap();
    assert_ne!(after.digest, before.digest, "the path leads elsewhere now");
    assert_eq!(during.unwrap(), before);
}

#[test]
fn a_file_that_changes_while_it_is_read_has_no_digest() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 4] = [
        ("longer", |p| fs::write(p, "echo fill and more\n").unwrap()),
        ("shorter", |p| fs::write(p, "echo\n").unwrap()),
        ("as long", |p| fs::write(p, "echo full\n").unwrap()),
        ("as long, its time put back", |p| {
            let was = fs::metadata(p).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            // Until the clock of the file system has moved on from the change time
            // the file had.
            while fs::metadata(p).unwrap().ctime_nsec() == was.ctime_nsec() {
                fs::write(p, "echo full\n").unwrap();
                let file = fs::File::options().write(true).open(p).unwrap();
                file.set_modified(was.modified().unwrap()).unwrap();
                assert!(std::time::Instant::now() < deadline, "the clock stands");
            }
            assert_eq!(
                fs::metadata(p).unwrap().modified().unwrap(),
                was.modified().unwrap()
            );
        }),
    ];
    for (what, change) in changes {
        let dir = skill();
        let script = dir.0.join("scripts/fill.sh");
        // An hour old, so that a rewrite moves the modification time for certain.
        let hour = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let file = fs::File::options().write(true).open(&script).unwrap();
        file.set_modified(hour).unwrap();
        drop(file);
        let read = dir.read_while(|step| {
            if matches!(step, Step::Opened("scripts/fill.sh")) {
                change(&script);
            }
        });
        assert_eq!(code(read), "changed_while_read", "{what}");
        assert_eq!(code(dir.read()), "a digest of 3 entries", "{what}");
    }
}

#[test]
fn a_file_added_after_the_listing_is_not_missed_in_silence() {
    for folder in ["", "scripts"] {
        let dir = skill();
        let path = dir.0.join(folder);
        let hour = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::open(&path).unwrap().set_modified(hour).unwrap();
        let read = dir.read_while(|step| {
            if matches!(step, Step::Listed(f) if f == folder) {
                fs::write(path.join("late.sh"), "x").unwrap();
            }
        });
        assert_eq!(code(read), "changed_while_read", "in {folder:?}");
    }
}

// --- names -------------------------------------------------------------------

#[test]
fn names_another_machine_takes_for_one_are_found_and_others_are_not() {
    let same = [
        ("README.md", "Readme.md"),
        ("\u{457}\u{436}\u{430}", "\u{407}\u{416}\u{410}"),
        ("caf\u{e9}", "cafe\u{301}"),
        ("CAF\u{c9}", "cafe\u{301}"),
        ("stra\u{df}e", "STRASSE"),
        ("\u{3a3}", "\u{3c2}"),
        ("\u{212a}", "k"),
        ("\u{212b}", "a\u{30a}"),
        // Three levels of composition in one letter, and two marks out of order.
        ("\u{1fa7}", "\u{3c9}\u{345}\u{314}\u{342}"),
        ("q\u{307}\u{323}", "q\u{323}\u{307}"),
        ("\u{d55c}", "\u{1112}\u{1161}\u{11ab}"),
        ("\u{ac00}", "\u{1100}\u{1161}"),
        ("run", "ru\u{200b}n"),
        ("run", "\u{202e}run"),
        ("run", "run\u{feff}"),
    ];
    for (a, b) in same {
        assert_eq!(same_name([a, "between", b].into_iter()), Some((a, b)));
        assert_eq!(key(a), key(b));
    }
    let other = [
        ("caf\u{e9}", "cafe"),
        ("\u{439}", "\u{438}"),
        // Two marks of ONE class are in an order that means something.
        ("a\u{301}\u{308}", "a\u{308}\u{301}"),
        ("\u{ac00}", "\u{ac01}"),
        ("\u{915}\u{94d}", "\u{915}"),
        ("a b", "ab"),
        ("a", "a."),
    ];
    for (a, b) in other {
        assert_eq!(same_name([a, b].into_iter()), None, "{a:?} {b:?}");
    }
}

#[test]
fn the_decomposition_table_was_read_whole() {
    let text = include_str!("nfd.txt");
    let items = |c: char| {
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .fold(0, |n, l| n + l.matches(c).count())
    };
    let table = names::read_table(text);
    assert_eq!((table.decomposition.len(), items('=')), (2081, 2081));
    assert_eq!((table.classes.len(), items(':')), (403, 403));
    assert!(table.classes.windows(2).all(|w| w[0].1 < w[1].0));
}

// --- the published vectors ---------------------------------------------------

/// Build a tree of the vector file.
fn build(tree: &Value) -> Dir {
    let dir = Dir::new();
    for item in tree.as_array().unwrap() {
        let raw = match item["path_hex"].as_str() {
            Some(hex) => unhex(hex),
            None => item["path"].as_str().unwrap().as_bytes().to_vec(),
        };
        let path = dir.0.join(OsStr::from_bytes(&raw));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        match item["type"].as_str().unwrap() {
            "dir" => fs::create_dir_all(&path).unwrap(),
            "link" => {
                let target = match item["target_hex"].as_str() {
                    Some(hex) => unhex(hex),
                    None => item["target"].as_str().unwrap().as_bytes().to_vec(),
                };
                symlink(OsStr::from_bytes(&target), &path).unwrap();
            }
            "fifo" => {
                let made = std::process::Command::new("mkfifo").arg(&path).status();
                assert!(made.unwrap().success());
            }
            "file" => {
                let content = match item["content_hex"].as_str() {
                    Some(hex) => unhex(hex),
                    None => item["content"].as_str().unwrap().as_bytes().to_vec(),
                };
                let mode = u32::from_str_radix(item["mode"].as_str().unwrap(), 8).unwrap();
                write_as(&path, &content, mode);
            }
            other => panic!("{other}"),
        }
    }
    dir
}

fn unhex(hex: &str) -> Vec<u8> {
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn every_published_vector_is_reproduced_from_a_real_folder() {
    let file = vectors();
    assert_eq!(file["form"]["domain"], json!(DIGEST_DOMAIN));
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 29);
    for vector in vectors {
        let name = &vector["name"];
        // macOS takes no path of 1024 bytes, and the test builds a tree by its paths.
        if cfg!(target_os = "macos") && name == "the_longest_path" {
            continue;
        }
        let skill = build(&vector["tree"]).read().unwrap();
        let entries: Vec<Value> = skill
            .entries
            .iter()
            .map(|e| {
                let mut v = serde_json::to_value(e).unwrap();
                v["frame_hex"] = json!(crate::audit::hex_lower(&frame(e)));
                v
            })
            .collect();
        assert_eq!(json!(entries), vector["entries"], "{name}");
        assert_eq!(json!(skill.excluded), vector["excluded"], "{name}");
        assert_eq!(json!(skill.digest), vector["digest"], "{name}");
        let uncovered: Vec<Value> = skill
            .uncovered()
            .iter()
            .map(|u| u.code_and_path())
            .map(|(code, path)| json!({"what": code, "path": path}))
            .collect();
        assert_eq!(json!(uncovered), vector["uncovered"], "{name}");
    }
}

/// Only where a file system keeps two names that differ only in case, and one
/// that is not UTF-8. macOS does neither.
#[cfg(target_os = "linux")]
#[test]
fn every_published_refusal_is_refused_by_its_name() {
    let file = vectors();
    let refused = file["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 12);
    for case in refused {
        let got = code(build(&case["tree"]).read());
        assert_eq!(json!(got), case["error"], "{}", case["name"]);
    }
}

#[test]
fn the_published_lock_is_written_byte_for_byte() {
    let file = vectors();
    let mut set = SkillSet::default();
    for (id, name) in file["lock"]["skills"].as_object().unwrap() {
        let all = file["vectors"].as_array().unwrap();
        let vector = all.iter().find(|v| v["name"] == *name).unwrap();
        set.add(id, build(&vector["tree"]).read().unwrap()).unwrap();
    }
    assert_eq!(
        SkillLock::pin(&set).to_json(),
        file["lock"]["text"].as_str().unwrap()
    );
}

// --- the lock ----------------------------------------------------------------

fn set(skills: &[(&str, &Dir)]) -> SkillSet {
    let mut set = SkillSet::default();
    for (id, dir) in skills {
        set.add(id, dir.read().unwrap()).unwrap();
    }
    set
}

fn lock_of(skills: &[(&str, &Dir)]) -> LockFile {
    LockFile::Readable(SkillLock::pin(&set(skills)))
}

fn text_of(lock: &LockFile) -> String {
    match lock {
        LockFile::Readable(lock) => lock.to_json(),
        LockFile::NotComparable(says) => panic!("{says}"),
    }
}

/// What a lock text turns out to be, in a word a test can compare.
fn parsed(text: &str) -> String {
    match LockFile::parse(text.as_bytes()) {
        Ok(LockFile::Readable(l)) => format!("a lock of {}", l.skills().len()),
        Ok(LockFile::NotComparable(says)) => format!("not comparable: {says}"),
        Err(LockError::Malformed(e)) => format!("malformed: {e}"),
        Err(LockError::Inconsistent { reason, .. }) => format!("inconsistent: {reason}"),
        Err(e) => format!("{e}"),
    }
}

#[test]
fn a_change_names_every_path_that_changed_was_added_or_is_gone() {
    let dir = skill();
    dir.put("gone.md", "x").link("latest", "scripts/fill.sh");
    let lock = lock_of(&[("pdf", &dir)]);
    let state = |dir: &Dir| compare(&lock, &set(&[("pdf", dir)]))["pdf"].clone();
    assert_eq!(state(&dir), SkillState::Pinned);
    fs::remove_file(dir.0.join("gone.md")).unwrap();
    fs::remove_file(dir.0.join("latest")).unwrap();
    // A file that holds the text of the link it replaces.
    dir.put("latest", "scripts/fill.sh")
        .put("new.md", "x")
        .put_as("scripts/fill.sh", "echo fill\n", 0o644)
        .put("references/fields.md", "Other.\n");
    assert_eq!(
        state(&dir),
        SkillState::Changed(vec![
            PathChange::Removed("gone.md".into()),
            PathChange::Changed("latest".into()),
            PathChange::Added("new.md".into()),
            PathChange::Changed("references/fields.md".into()),
            PathChange::Changed("scripts/fill.sh".into()),
        ])
    );
}

#[test]
fn every_skill_that_is_there_or_pinned_has_a_state() {
    let (a, b) = (skill(), skill());
    b.put("SKILL.md", "Other.\n");
    let lock = lock_of(&[("kept", &a), ("gone", &a), ("edited", &a)]);
    let now = set(&[("kept", &a), ("edited", &b), ("new", &b)]);
    let states = compare(&lock, &now);
    assert_eq!(states.len(), 4);
    assert_eq!(states["kept"], SkillState::Pinned);
    assert_eq!(states["gone"], SkillState::Removed);
    assert_eq!(states["new"], SkillState::Unpinned);
    assert_eq!(
        states["edited"],
        SkillState::Changed(vec![PathChange::Changed("SKILL.md".into())])
    );
}

#[test]
fn a_skill_that_has_no_digest_is_not_one_that_is_gone() {
    let (a, broken) = (skill(), skill());
    let _socket = std::os::unix::net::UnixListener::bind(broken.0.join("s")).unwrap();
    let why = broken.read().map(|s| s.entries.len()).unwrap_err();
    let unreadable = SkillState::Unreadable {
        code: "special_file",
        path: "s".to_string(),
    };
    let lock = lock_of(&[("pdf", &a)]);
    let mut now = SkillSet::default();
    now.add_unreadable("pdf", &why).unwrap();
    now.add_unreadable("new", &why).unwrap();
    let states = compare(&lock, &now);
    assert_eq!(states["pdf"], unreadable);
    assert_eq!(states["new"], unreadable);
    let other = LockFile::NotComparable("version 2".to_string());
    assert_eq!(compare(&other, &now)["pdf"], unreadable);
    assert!(SkillLock::pin(&now).skills().is_empty());
    // It counts as a folder with the id, whichever comes first.
    now.add("pdf", a.read().unwrap()).unwrap();
    assert_eq!(compare(&lock, &now)["pdf"], SkillState::Duplicate);
    let mut now = set(&[("pdf", &a)]);
    now.add_unreadable("PDF", &why).unwrap();
    assert_eq!(compare(&lock, &now)["pdf"], SkillState::Duplicate);
    assert_eq!(compare(&lock, &now)["PDF"], SkillState::Duplicate);
}

#[test]
fn two_folders_with_one_id_are_both_without_a_pin() {
    let (a, b) = (skill(), skill());
    b.put("SKILL.md", "Other.\n");
    let lock = lock_of(&[("pdf", &a), ("xls", &a)]);
    // The pinned one is among them, first or last, and it does not help.
    for order in [[&a, &b, &a], [&b, &a, &a]] {
        let now = set(&[
            ("pdf", order[0]),
            ("pdf", order[1]),
            ("pdf", order[2]),
            ("xls", &a),
        ]);
        let states = compare(&lock, &now);
        assert_eq!(states["pdf"], SkillState::Duplicate);
        assert_eq!(states["xls"], SkillState::Pinned);
        assert_eq!(states.len(), 2);
        let again = SkillLock::pin(&now);
        assert_eq!(again.skills().keys().collect::<Vec<_>>(), ["xls"]);
    }
    let now = set(&[("pdf", &a), ("PDF", &a)]);
    assert_eq!(compare(&lock, &now)["pdf"], SkillState::Duplicate);
    assert_eq!(compare(&lock, &now)["PDF"], SkillState::Duplicate);
    assert_eq!(now.duplicates().len(), 2);
    assert!(now.skills().is_empty());
}

#[test]
fn a_lock_of_another_form_is_not_comparable_and_never_a_change() {
    let dir = skill();
    let text = text_of(&lock_of(&[("pdf", &dir)]));
    let edits = [
        ("\"version\": 1", "\"version\": 2", "version 2"),
        ("\"version\": 1", "\"version\": 1.0", "version 1.0"),
        ("\"version\": 1", "\"version\": \"1\"", "version \"1\""),
        ("\"sha256\",\n", "\"blake3\",\n", "algorithm \"blake3\""),
        ("skill-lock/v1", "skill-lock/v2", "skill-lock/v2\""),
        ("  \"version\": 1,\n", "", "version unnamed"),
        // A later version may hold anything.
        (
            "\"version\": 1,\n  \"skills\": {",
            "\"version\": 2,\n  \"signed_by\": [1],\n  \"skills\": {\"x\": 5, ",
            "version 2",
        ),
    ];
    for (from, to, says) in edits {
        let edited = text.replacen(from, to, 1);
        assert_ne!(edited, text, "{from}");
        let got = parsed(&edited);
        assert!(
            got.starts_with("not comparable: ") && got.contains(says),
            "{got}"
        );
        let lock = LockFile::parse(edited.as_bytes()).unwrap();
        let states = compare(&lock, &set(&[("pdf", &dir), ("new", &dir)]));
        assert_eq!(states.len(), 2);
        for state in states.values() {
            assert!(matches!(state, SkillState::LockNotComparable(s) if s.contains(says)));
        }
    }
    // An MCP lock has the algorithm and the version, and is not a skill lock.
    let mcp = json!({"algorithm": "sha256", "version": 1, "tools": {}}).to_string();
    assert!(
        parsed(&mcp).starts_with("not comparable: schema unnamed"),
        "{}",
        parsed(&mcp)
    );
}

#[test]
fn a_lock_cut_short_at_any_byte_is_an_error() {
    let text = text_of(&lock_of(&[("pdf", &skill())]));
    assert_eq!(parsed(&text), "a lock of 1");
    let whole = text.trim_end().len();
    for end in 0..whole {
        let got = parsed(&text[..end]);
        assert!(got.starts_with("malformed: "), "{end} of {whole}: {got}");
    }
}

#[test]
fn a_lock_with_a_field_or_a_key_that_should_not_be_there_is_an_error() {
    let text = text_of(&lock_of(&[("pdf", &skill())]));
    let digest = "      \"digest\"";
    let edits = [
        (
            "\"version\": 1,",
            "\"version\": 1, \"note\": 1,",
            "malformed: unknown field `note`",
        ),
        (
            digest,
            "      \"by\": \"me\", \"digest\"",
            "malformed: unknown field `by`",
        ),
        (
            "\"x\": false",
            "\"mode\": 420, \"x\": false",
            "malformed: unknown field `mode`",
        ),
        (
            "\"version\": 1,",
            "\"version\": 1, \"version\": 1,",
            "malformed: duplicate field `version`",
        ),
        (
            "\"x\": false",
            "\"x\": true, \"x\": false",
            "malformed: duplicate field `x`",
        ),
        ("\"x\": false", "\"x\": 0", "malformed: invalid type"),
        (
            "\"type\": \"file\"",
            "\"type\": \"device\"",
            "malformed: unknown variant `device`",
        ),
        (", \"x\": false}", "}", "malformed: missing field `x`"),
    ];
    for (from, to, says) in edits {
        let edited = text.replacen(from, to, 1);
        assert_ne!(edited, text, "{from}");
        assert!(
            parsed(&edited).starts_with(says),
            "{says}: {}",
            parsed(&edited)
        );
    }
    // The pin that counts would be the second, and the one that is read the first.
    let start = text.find("    \"pdf\"").unwrap();
    let end = text.rfind("\n  }\n}").unwrap();
    let twice = format!("{},\n{}{}", &text[..end], &text[start..end], &text[end..]);
    assert!(
        parsed(&twice).contains("the skill \"pdf\" is there twice"),
        "{}",
        parsed(&twice)
    );
    // `serde` takes a list for a record; a lock does not.
    let mut lock: Value = serde_json::from_str(&text).unwrap();
    let pin = lock["skills"]["pdf"].clone();
    lock["skills"]["pdf"] = json!([pin["digest"], pin["excluded"], pin["files"]]);
    assert!(
        parsed(&lock.to_string()).contains("another shape"),
        "{}",
        parsed(&lock.to_string())
    );
}

#[test]
fn a_lock_that_does_not_add_up_is_an_error() {
    let empty = ContentHash::of(b"");
    let some = ContentHash::of(b"x");
    let item = |path: &str, kind, sha256, x| SkillEntry {
        path: path.to_string(),
        kind,
        sha256,
        x,
    };
    let file = |path: &str| item(path, EntryKind::File, some, false);
    // The digest is made to follow from the entries, so that only the entries are
    // at fault.
    let lock = |id: &str, entries: Vec<SkillEntry>| {
        json!({"schema": LOCK_SCHEMA, "algorithm": LOCK_ALGORITHM, "version": LOCK_VERSION,
            "skills": {id: {"digest": digest_of(&entries), "excluded": [], "files": entries}}})
        .to_string()
    };
    assert_eq!(
        parsed(&lock("pdf", vec![file("a"), file("b/c")])),
        "a lock of 1"
    );
    for path in [
        "../a",
        "/etc/passwd",
        "a/../../b",
        "a//b",
        "a/",
        "",
        ".",
        "./a",
        "a\0b",
    ] {
        let got = parsed(&lock("pdf", vec![file(path)]));
        assert!(
            got.contains("is not a path inside the skill's folder"),
            "{path:?}: {got}"
        );
    }
    for (entries, says) in [
        (vec![file("b"), file("a")], "out of order or there twice"),
        (vec![file("a"), file("a")], "out of order or there twice"),
        (
            vec![item("a", EntryKind::Link, some, true)],
            "marked executable",
        ),
        (
            vec![item("a", EntryKind::Dir, empty, true)],
            "marked executable",
        ),
        (
            vec![item("a", EntryKind::Dir, some, false)],
            "an empty directory with content",
        ),
        (vec![file(".git")], "is left out of every digest"),
        (vec![file(".git/x")], "is left out of every digest"),
        (
            vec![item(".git/x", EntryKind::Link, some, false)],
            "is left out of every digest",
        ),
        (
            vec![file(&"p".repeat(1025))],
            "longer or deeper than a folder has",
        ),
        (
            vec![file(&format!("{}f", "d/".repeat(64)))],
            "longer or deeper than a folder has",
        ),
        (
            vec![file("a"), file("a-b"), file("a/b")],
            "\"a/b\" is below \"a\"",
        ),
        (
            vec![item("a", EntryKind::Dir, empty, false), file("a/b/c")],
            "\"a/b/c\" is below \"a\"",
        ),
    ] {
        let got = parsed(&lock("pdf", entries));
        assert!(
            got.starts_with("inconsistent: ") && got.contains(says),
            "{says}: {got}"
        );
    }
    for id in ["", ".", "..", "a/b", "/"] {
        let got = parsed(&lock(id, vec![file("a")]));
        assert!(got.contains("cannot name a skill"), "{id:?}: {got}");
        let added = SkillSet::default().add(id, skill().read().unwrap());
        assert!(matches!(added, Err(LockError::BadId(_))), "{id:?}");
    }
    // The longest and the deepest path a folder may have.
    let most = format!("{}{}", "d/".repeat(63), "p".repeat(1024 - 126));
    assert_eq!(parsed(&lock("pdf", vec![file(&most)])), "a lock of 1");
    // One line of one file changed by hand, or one digest: neither stands alone.
    let text = text_of(&lock_of(&[("pdf", &skill())]));
    let was = ContentHash::of(b"Fields.\n").to_string();
    let edited = text.replacen(&was, &some.to_string(), 1);
    assert_ne!(edited, text);
    assert!(
        parsed(&edited).contains("and its files make"),
        "{}",
        parsed(&edited)
    );
    assert!(parsed(&text.replacen(&was, &was.to_uppercase(), 1)).contains("64 lower-case hex"));
}

#[test]
fn the_same_skills_are_written_as_the_same_bytes() {
    let place = Dir::new();
    let path = place.0.join(LOCK_FILE);
    let (a, b) = (skill(), skill());
    b.put("more\nlines \"quoted\" \\ \u{457}", "x");
    let first = lock_of(&[("xls", &a), ("pdf", &b), ("doc", &a)]);
    let second = lock_of(&[("doc", &a), ("xls", &a), ("pdf", &b)]);
    let write = |lock: &LockFile| match lock {
        LockFile::Readable(l) => write_lock(&path, l).map(|()| fs::read(&path).unwrap_or_default()),
        LockFile::NotComparable(says) => panic!("{says}"),
    };
    let bytes = write(&first).unwrap();
    assert!(!bytes.is_empty(), "nothing was written");
    let node = fs::metadata(&path).unwrap().ino();
    assert_eq!(write(&second).unwrap(), bytes);
    assert_ne!(fs::metadata(&path).unwrap().ino(), node, "written in place");
    let back = read_lock(&path).unwrap();
    assert_eq!(back, first);
    assert_eq!(write(&back).unwrap(), bytes, "read and written again");
    let left: Vec<_> = fs::read_dir(&place.0).unwrap().collect();
    assert_eq!(left.len(), 1, "only the lock is left: {left:?}");
    assert_eq!(
        text_of(&LockFile::Readable(SkillLock::default())),
        concat!(
            "{\n  \"schema\": \"tokenfuse.skill-lock/v1\",\n  \"algorithm\": \"sha256\",\n",
            "  \"version\": 1,\n  \"skills\": {}\n}\n"
        )
    );
    assert_eq!(parsed(&SkillLock::default().to_json()), "a lock of 0");
}

#[test]
fn a_lock_that_cannot_be_written_leaves_the_old_one_and_nothing_beside_it() {
    let place = Dir::new();
    // A directory with something in it stands where the lock goes, so that the
    // last step fails for root too.
    let path = place.0.join("taken");
    place.put("taken/old", "old");
    assert!(matches!(
        write_lock(&path, &SkillLock::default()),
        Err(LockError::Io(_))
    ));
    assert_eq!(fs::read_to_string(path.join("old")).unwrap(), "old");
    assert_eq!(fs::read_dir(&place.0).unwrap().count(), 1);
    assert!(write_lock(&place.0.join("no/such/lock"), &SkillLock::default()).is_err());
    assert!(write_lock(Path::new("/"), &SkillLock::default()).is_err());
}

#[test]
fn a_lock_that_is_missing_or_too_large_is_an_error_and_not_an_empty_one() {
    let place = Dir::new();
    let path = place.0.join(LOCK_FILE);
    let missing = read_lock(&path);
    assert!(
        matches!(&missing, Err(LockError::Io(e)) if e.kind() == io::ErrorKind::NotFound),
        "{missing:?}"
    );
    fs::File::create(&path)
        .unwrap()
        .set_len(MAX_LOCK_BYTES + 1)
        .unwrap();
    assert!(matches!(read_lock(&path), Err(LockError::TooLarge)));
    fs::write(&path, "").unwrap();
    assert!(matches!(read_lock(&path), Err(LockError::Malformed(_))));
}
