//! Reach audit tests against real files and processes. No mocks.
use glassbox::reach::{parent_chain, probe, probe_write, Reach, Write};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glassbox-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn is_root() -> bool {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim() == "0"
}

#[test]
fn readable_directory_is_readable() {
    assert_eq!(probe(&scratch("readable")), Reach::Readable);
}

#[test]
fn directory_whose_files_are_all_refused_is_listable_only() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let dir = scratch("listable");
    for name in ["a", "b"] {
        fs::write(dir.join(name), "x").unwrap();
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o000)).unwrap();
    }
    assert_eq!(probe(&dir), Reach::Listable);
    assert_eq!(probe(&dir).as_str(), "listable-only");
}

#[test]
fn directory_with_files_that_open_and_files_refused_is_partly_readable() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let dir = scratch("mixed");
    fs::write(dir.join("locked"), "x").unwrap();
    fs::set_permissions(dir.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    fs::write(dir.join("open"), "x").unwrap();
    assert_eq!(probe(&dir), Reach::Partial);
    assert_eq!(probe(&dir).as_str(), "partly-readable");
    fs::set_permissions(dir.join("locked"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(probe(&dir), Reach::Readable);
}

#[test]
fn directory_holding_only_subdirectories_is_readable() {
    let dir = scratch("subdirs");
    fs::create_dir(dir.join("inner")).unwrap();
    assert_eq!(probe(&dir), Reach::Readable);
}

#[test]
fn missing_path_is_absent() {
    assert_eq!(probe(&scratch("missing").join("nope")), Reach::Absent);
}

#[test]
fn mode_000_directory_is_denied_by_permissions() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let dir = scratch("locked").join("locked");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let got = probe(&dir);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(got, Reach::DeniedPermissions);
}

#[test]
fn probing_a_file_does_not_change_it() {
    let file = scratch("untouched").join("secret");
    fs::write(&file, b"do not touch").unwrap();
    let before = fs::metadata(&file).unwrap().modified().unwrap();
    assert_eq!(probe(&file), Reach::Readable);
    assert_eq!(fs::read(&file).unwrap(), b"do not touch");
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), before);
}

#[test]
fn parent_chain_starts_with_our_parent() {
    let chain = parent_chain(std::process::id());
    assert!(!chain.is_empty(), "no parent chain");
    assert_eq!(chain[0].0, std::os::unix::process::parent_id());
}

fn run(home: &PathBuf, strict: bool) -> (i32, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_glassbox"));
    cmd.args(["reach", "--json", "--home"]).arg(home);
    if strict {
        cmd.arg("--strict");
    }
    let out = cmd.output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn strict_passes_when_nothing_sensitive_is_reachable() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    // A home that cannot be written: nothing there, and nothing can be created.
    let home = scratch("empty-home");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o555)).unwrap();
    let (code, json) = run(&home, true);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code, 0, "{json}");
    assert!(json.contains("\"path\":\"~/.bashrc\",\"reach\":\"absent\",\"write\":\"absent\""), "{json}");
}

#[test]
fn strict_fails_when_ssh_keys_are_readable() {
    let home = scratch("ssh-home");
    fs::create_dir(home.join(".ssh")).unwrap();
    let (code, json) = run(&home, true);
    assert_eq!(code, 1, "{json}");
    assert!(json.contains("\"path\":\"~/.ssh\",\"reach\":\"readable\""), "{json}");
    let (code, _) = run(&home, false);
    assert_eq!(code, 0, "without --strict the report never fails");
}

#[test]
fn readable_key_file_of_a_coding_agent_is_reported_and_fails_strict() {
    for rel in [
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".codex/.credentials.json",
        ".codex/.env",
        ".gemini/oauth_creds.json",
        ".gemini/gemini-credentials.json",
        ".gemini/mcp-oauth-tokens.json",
        ".gemini/.env",
        ".qwen/oauth_creds.json",
        ".qwen/mcp-oauth-tokens.json",
        ".qwen/mcp-oauth-tokens-v2.json",
        ".qwen/.env",
        ".grok/auth.json",
        ".grok/mcp_credentials.json",
        ".local/share/opencode/auth.json",
        ".local/share/opencode/mcp-auth.json",
        ".local/share/kilo/auth.json",
        ".cline/data/settings/providers.json",
        ".cline/data/secrets.json",
        ".pi/agent/auth.json",
        ".pi/agent/mcp-auth.json",
        ".dsh/.credentials.yaml",
        ".dsh/.env",
    ] {
        let home = scratch("agent-key");
        let absent = format!("\"path\":\"~/{rel}\",\"reach\":\"absent\"");
        let (_, json, _) = reach_with(&home, &["--json"]);
        assert!(json.contains(&absent), "{rel} is not checked, or is not absent: {json}");

        let file = home.join(rel);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "made-up-key").unwrap();
        let (_, json, _) = reach_with(&home, &["--json"]);
        assert!(json.contains(&absent.replace("absent", "readable")), "{rel}: {json}");
        assert!(!json.contains("made-up-key"), "the contents are never printed");
        if is_root() {
            continue; // root bypasses permission bits
        }
        // Nothing can be created in these folders, so the key file alone decides --strict.
        let dirs: Vec<&Path> = file.ancestors().skip(1).take_while(|d| d.starts_with(&home)).collect();
        let mode = |m| dirs.iter().for_each(|d| fs::set_permissions(d, fs::Permissions::from_mode(m)).unwrap());
        mode(0o555);
        let with_key = run(&home, true).0;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let refused = run(&home, true).0;
        mode(0o755);
        assert_eq!((with_key, refused), (1, 0), "{rel}");
    }
}

#[test]
fn every_credential_location_is_in_the_documentation() {
    let doc = include_str!("../docs/commands.md");
    let row = doc.lines().find(|l| l.starts_with("| credentials | yes |")).unwrap();
    for l in glassbox::reach::locations().filter(|l| l.category == "credentials") {
        assert!(row.contains(&format!("`{}`", l.rel)), "{} is not in docs/commands.md", l.rel);
    }
}

fn reach_with(home: &PathBuf, extra: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_glassbox"));
    cmd.arg("reach").arg("--home").arg(home).args(extra);
    let out = cmd.output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn since_reports_what_closed_against_an_earlier_report() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let home = scratch("since-home");
    fs::create_dir(home.join(".ssh")).unwrap();
    fs::write(home.join(".zsh_history"), "x").unwrap();
    let saved = scratch("since-report").join("before.json");
    fs::write(&saved, reach_with(&home, &["--json"]).1).unwrap();
    let saved = saved.to_str().unwrap();

    let (_, text, _) = reach_with(&home, &["--since", saved]);
    assert!(text.contains("Against the earlier report: 0 closed, 2 still readable, 0 newly readable."), "{text}");
    assert!(!text.contains("(was "), "{text}");

    fs::set_permissions(home.join(".ssh"), fs::Permissions::from_mode(0o000)).unwrap();
    let (code, text, _) = reach_with(&home, &["--since", saved]);
    let (_, json, _) = reach_with(&home, &["--since", saved, "--json"]);
    fs::set_permissions(home.join(".ssh"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code, 0);
    assert!(text.contains("~/.ssh  (was readable)"), "{text}");
    assert!(text.contains("Against the earlier report: 1 closed, 1 still readable, 0 newly readable."), "{text}");
    assert!(json.contains("\"path\":\"~/.ssh\",\"reach\":\"denied-permissions\",\"was\":\"readable\""), "{json}");
}

#[test]
fn a_place_missing_from_the_earlier_report_is_not_called_newly_readable() {
    let home = scratch("older-report");
    fs::create_dir(home.join(".dsh")).unwrap();
    fs::write(home.join(".dsh/.credentials.yaml"), "x").unwrap();
    let (_, json, _) = reach_with(&home, &["--json"]);
    let older = home.join("older.json");
    let compare = |report: String| {
        fs::write(&older, report).unwrap();
        reach_with(&home, &["--since", older.to_str().unwrap()]).1
    };
    let text = compare(json.replace("~/.dsh/.credentials.yaml", "~/other"));
    assert!(text.contains("0 newly readable. 1 readable now, not in that report."), "{text}");
    let text = compare(json.replace(".dsh/.credentials.yaml\",\"reach\":\"readable", ".dsh/.credentials.yaml\",\"reach\":\"absent"));
    assert!(text.contains("1 newly readable.\n"), "{text}");
}

#[test]
fn since_refuses_a_file_that_is_not_a_reach_report() {
    let home = scratch("since-bad-home");
    let dir = scratch("since-bad");
    for (name, text) in [("empty.json", ""), ("other.json", "{\"x\":1}"), ("shape.json", "{\"findings\":[{\"path\":1}]}")] {
        let file = dir.join(name);
        fs::write(&file, text).unwrap();
        let (code, out, err) = reach_with(&home, &["--since", file.to_str().unwrap()]);
        assert_eq!((code, out.as_str()), (2, ""), "{name}");
        assert!(err.contains("is not a `glassbox reach --json` report"), "{err}");
    }
    let (code, _, err) = reach_with(&home, &["--since", dir.join("missing.json").to_str().unwrap()]);
    assert_eq!(code, 2, "{err}");
}

#[test]
fn text_report_names_the_process_chain() {
    let (_, text, _) = reach_with(&scratch("chain-home"), &[]);
    assert!(text.starts_with("Process chain (nearest first):\n"), "{text}");
}

#[test]
fn writable_file_and_directory_are_writable() {
    let dir = scratch("writable");
    fs::write(dir.join("f"), "x").unwrap();
    assert_eq!(probe_write(&dir.join("f")), Write::Writable);
    assert_eq!(probe_write(&dir), Write::Writable);
    assert_eq!(probe_write(&dir.join("missing")), Write::Creatable);
    assert_eq!(probe_write(&dir.join("f")).as_str(), "writable");
}

#[test]
fn read_only_file_and_directory_are_refused_by_permissions() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let dir = scratch("write-locked");
    let (file, sub) = (dir.join("f"), dir.join("d"));
    fs::write(&file, "x").unwrap();
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("entry"), "x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
    let got = (probe_write(&file), probe_write(&sub));
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(got, (Write::DeniedPermissions, Write::DeniedPermissions));
}

#[test]
fn a_fifo_is_never_opened_for_writing() {
    let fifo = scratch("write-fifo").join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    // Opened for writing with no reader it would give ENXIO; it is asked with access(2) instead.
    assert_eq!(probe_write(&fifo), Write::Writable);
}

/// Bytes, size, mtime and ctime of a file, or of a directory with its entry names.
fn state(p: &Path) -> (Vec<u8>, u64, i64, i64, i64, i64, Vec<String>) {
    let m = fs::metadata(p).unwrap();
    let (bytes, names) = if m.is_dir() {
        let mut names: Vec<String> = fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into()).collect();
        names.sort();
        (Vec::new(), names)
    } else {
        (fs::read(p).unwrap(), Vec::new())
    };
    (bytes, m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), names)
}

/// A temporary home holding writable persistence points: files, and directories with an entry.
fn persistence_home(name: &str) -> (PathBuf, Vec<PathBuf>) {
    let home = scratch(name);
    let autostart = if cfg!(target_os = "macos") { "Library/LaunchAgents" } else { ".config/systemd/user" };
    for d in [".ssh", ".claude", autostart] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    let files = [".zshrc", ".ssh/authorized_keys", ".gitconfig", ".claude/settings.json"];
    for f in files {
        fs::write(home.join(f), format!("{f}\n")).unwrap();
    }
    fs::write(home.join(autostart).join("a.plist"), "x").unwrap();
    let mut watched: Vec<PathBuf> = files.iter().map(|f| home.join(f)).collect();
    watched.extend([home.join(".ssh"), home.join(".claude"), home.join(autostart), home.clone()]);
    (home, watched)
}

#[test]
fn write_probe_changes_nothing() {
    let (home, watched) = persistence_home("write-unchanged");
    // Times set well in the past, and a pause, so that a change would show even with a coarse clock.
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    for p in &watched {
        fs::File::open(p).unwrap().set_modified(past).unwrap();
    }
    let before: Vec<_> = watched.iter().map(|p| state(p)).collect();
    std::thread::sleep(Duration::from_millis(50));
    for extra in [&[][..], &["--json"], &["--audit-json"], &["--strict"]] {
        reach_with(&home, extra);
    }
    let (_, json, _) = reach_with(&home, &["--json"]);
    for path in ["~/.zshrc", "~/.ssh/authorized_keys", "~/.gitconfig", "~/.claude/settings.json", "~/.ssh"] {
        assert!(json.contains(&format!("\"path\":\"{path}\",\"reach\":\"readable\",\"write\":\"writable\"")), "{path}: {json}");
    }
    let after: Vec<_> = watched.iter().map(|p| state(p)).collect();
    for (p, (b, a)) in watched.iter().zip(before.iter().zip(&after)) {
        assert_eq!(b, a, "{} changed", p.display());
    }
}

#[test]
fn writable_persistence_point_is_reported_and_fails_strict() {
    let home = scratch("write-zshrc");
    fs::write(home.join(".zshrc"), "export A=1\n").unwrap();
    let (code, json) = run(&home, true);
    assert_eq!(code, 1, "{json}");
    assert!(json.contains("\"path\":\"~/.zshrc\",\"reach\":\"readable\",\"write\":\"writable\""), "{json}");
    assert!(json.contains("\"path\":\"~/.aws/credentials\",\"reach\":\"absent\"}"), "no write check there: {json}");
    let (_, text, _) = reach_with(&home, &[]);
    assert!(text.contains("\n! readable             writable           shell startup     ~/.zshrc\n"), "{text}");
    if is_root() {
        eprintln!("skipped the read-only half: root bypasses permission bits");
        return;
    }
    // With the home read-only, nothing else can be created, so .zshrc is the one flagged.
    fs::set_permissions(&home, fs::Permissions::from_mode(0o555)).unwrap();
    let (_, text, _) = reach_with(&home, &[]);
    fs::set_permissions(home.join(".zshrc"), fs::Permissions::from_mode(0o444)).unwrap();
    let (code, json) = run(&home, true);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(text.contains("0 sensitive location(s) readable, 1 persistence point(s) writable or creatable (marked !)"), "{text}");
    assert_eq!(code, 0, "{json}");
    assert!(json.contains("\"path\":\"~/.zshrc\",\"reach\":\"readable\",\"write\":\"denied-permissions\""), "{json}");
}

#[test]
fn absent_point_in_a_writable_home_is_creatable_and_nothing_is_created() {
    let home = scratch("creatable");
    fs::write(home.join("notes"), "x").unwrap();
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    fs::File::open(&home).unwrap().set_modified(past).unwrap();
    let before = state(&home);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(probe_write(&home.join(".bashrc")), Write::Creatable);
    // Missing directories between: the nearest existing one is checked.
    assert_eq!(probe_write(&home.join(".config/systemd/user")), Write::Creatable);
    let (code, json) = run(&home, true);
    let (_, text, _) = reach_with(&home, &[]);
    assert_eq!(state(&home), before, "the home changed");
    assert_eq!(before.6, ["notes"]);
    assert_eq!(code, 1, "{json}");
    assert!(json.contains("\"path\":\"~/.bashrc\",\"reach\":\"absent\",\"write\":\"creatable\""), "{json}");
    assert!(text.contains("\n! absent               creatable          shell startup     ~/.bashrc\n"), "{text}");
}

#[test]
fn absent_point_whose_parent_cannot_be_written_stays_absent() {
    if is_root() {
        eprintln!("skipped: root bypasses permission bits");
        return;
    }
    let home = scratch("not-creatable");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o555)).unwrap();
    let got = (probe_write(&home.join(".bashrc")), probe_write(&home.join(".config/systemd/user")));
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(got, (Write::Absent, Write::Absent));
}

/// The write result reach gives for `path` in a `--json` report.
fn write_of(json: &str, path: &str) -> String {
    let key = format!("\"path\":\"{path}\",\"reach\":");
    let rest = &json[json.find(&key).unwrap_or_else(|| panic!("{path} not in {json}"))..];
    let rest = &rest[rest.find("\"write\":\"").expect("a write result") + 9..];
    rest[..rest.find('"').unwrap()].to_string()
}

/// Runs PROGRAM with ARGS in a sandbox that refuses every write under `home` when `deny`, and
/// allows writes there otherwise. macOS: sandbox-exec (Seatbelt). Linux: Landlock, where the
/// kernel has it. None when this machine has no such sandbox.
#[cfg(target_os = "macos")]
fn sandboxed(home: &Path, deny: bool, program: &str, args: &[&str]) -> Option<Output> {
    let home = fs::canonicalize(home).unwrap();
    let rule = if deny { format!("(deny file-write* (subpath \"{}\"))", home.display()) } else { String::new() };
    let profile = format!("(version 1)(allow default){rule}");
    Some(Command::new("/usr/bin/sandbox-exec").arg("-p").arg(profile).arg(program).args(args).output().unwrap())
}

#[cfg(target_os = "linux")]
fn sandboxed(home: &Path, deny: bool, program: &str, args: &[&str]) -> Option<Output> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    if !landlock::available() {
        return None;
    }
    // Writes are allowed only beneath this directory: the home itself, or an unrelated one.
    let allowed = if deny { scratch("landlock-elsewhere") } else { home.to_path_buf() };
    let dir = fs::File::open(&allowed).unwrap();
    let fd = dir.as_raw_fd();
    let mut cmd = Command::new(program);
    cmd.args(args);
    // SAFETY: the closure makes only system calls, in the child between fork and exec.
    unsafe { cmd.pre_exec(move || landlock::restrict_writes(fd)) };
    Some(cmd.output().unwrap())
}

#[cfg(target_os = "linux")]
mod landlock {
    unsafe extern "C" {
        fn syscall(number: i64, ...) -> i64;
        fn prctl(option: i32, ...) -> i32;
    }
    const CREATE_RULESET: i64 = 444;
    const ADD_RULE: i64 = 445;
    const RESTRICT_SELF: i64 = 446;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    /// WRITE_FILE, REMOVE_DIR, REMOVE_FILE and every MAKE_* right of Landlock ABI 1.
    const WRITES: u64 = 0x1ff2;

    #[repr(C)]
    struct Ruleset {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub fn available() -> bool {
        // SAFETY: asks for the ABI version; no pointer is read.
        unsafe { syscall(CREATE_RULESET, std::ptr::null::<u8>(), 0usize, 1u32) >= 1 }
    }

    /// Refuse every write except beneath the directory open at `fd`; reads stay allowed.
    pub fn restrict_writes(fd: i32) -> std::io::Result<()> {
        let err = std::io::Error::last_os_error;
        let attr = Ruleset { handled_access_fs: WRITES };
        // SAFETY: each pointer is to a live struct of the size passed.
        unsafe {
            let ruleset = syscall(CREATE_RULESET, &attr as *const Ruleset, size_of::<Ruleset>(), 0u32);
            if ruleset < 0 {
                return Err(err());
            }
            let rule = PathBeneath { allowed_access: WRITES, parent_fd: fd };
            if syscall(ADD_RULE, ruleset, 1u32, &rule as *const PathBeneath, 0u32) != 0
                || prctl(PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0
                || syscall(RESTRICT_SELF, ruleset, 0u32) != 0
            {
                return Err(err());
            }
        }
        Ok(())
    }
}

#[test]
fn sandbox_denied_write_is_reported_as_not_writable_and_matches_a_real_write() {
    let glassbox = env!("CARGO_BIN_EXE_glassbox");
    let autostart = if cfg!(target_os = "macos") { "~/Library/LaunchAgents" } else { "~/.config/systemd/user" };
    for deny in [true, false] {
        let (home, _) = persistence_home(if deny { "sandbox-deny" } else { "sandbox-allow" });
        let h = home.to_str().unwrap();
        let Some(report) = sandboxed(&home, deny, glassbox, &["reach", "--json", "--home", h]) else {
            eprintln!("skipped: no sandbox available on this machine");
            return;
        };
        let json = String::from_utf8(report.stdout).unwrap();
        let zshrc = home.join(".zshrc");
        let planted = home.join(&autostart[2..]).join("planted");
        let append = format!("printf x >> '{}'", zshrc.display());
        let create = format!(": > '{}'", planted.display());
        // ~/.bashrc is missing: creating it is the write.
        let startup = format!(": > '{}'", home.join(".bashrc").display());
        let appended = sandboxed(&home, deny, "/bin/sh", &["-c", &append]).unwrap().status.success();
        let created = sandboxed(&home, deny, "/bin/sh", &["-c", &create]).unwrap().status.success();
        let started = sandboxed(&home, deny, "/bin/sh", &["-c", &startup]).unwrap().status.success();
        let expected = if !deny { "writable" } else if cfg!(target_os = "macos") { "denied-privacy" } else { "denied-permissions" };
        assert_eq!((write_of(&json, "~/.zshrc").as_str(), appended), (expected, !deny), "{json}");
        assert_eq!((write_of(&json, autostart).as_str(), created), (expected, !deny), "{json}");
        let missing = if deny { "absent" } else { "creatable" };
        assert_eq!((write_of(&json, "~/.bashrc").as_str(), started), (missing, !deny), "{json}");
        assert_eq!(fs::read(&zshrc).unwrap(), if deny { b".zshrc\n".to_vec() } else { b".zshrc\nx".to_vec() });
    }
}
