//! `glassbox watch` against real transcript files, real files and real processes. No mocks.
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SECRET: &str = "sk-test-SECRET-do-not-copy";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glassbox-watch-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// One assistant turn calling `tool` with `input`, in Claude Code's transcript format.
fn call(id: usize, tool: &str, input: &str, output_tokens: u64) -> String {
    format!(
        r#"{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"t{id}","name":"{tool}","input":{input}}}],"usage":{{"input_tokens":10,"output_tokens":{output_tokens}}}}}}}"#
    )
}

fn result(id: usize, error: bool) -> String {
    format!(
        r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"t{id}","content":"output {SECRET}","is_error":{error}}}]}}}}"#
    )
}

fn transcript(dir: &Path, lines: &[String]) -> PathBuf {
    let path = dir.join("session.jsonl");
    fs::write(&path, lines.join("\n") + "\n").unwrap();
    path
}

fn repeated(n: usize) -> Vec<String> {
    let input = format!(r#"{{"command":"curl https://example.invalid/{SECRET}"}}"#);
    (0..n).flat_map(|i| [call(i, "Bash", &input, 50), result(i, false)]).collect()
}

fn once(args: &[&str], home: &Path) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .arg("watch").args(args).arg("--once").arg("--home").arg(home).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn loop_trigger_fires_at_four_identical_calls_not_three() {
    let dir = scratch("loop");
    let three = transcript(&dir, &repeated(3));
    assert_eq!(once(&[three.to_str().unwrap()], &dir).0, 0);
    let four = transcript(&dir, &repeated(4));
    let (code, out) = once(&[four.to_str().unwrap()], &dir);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("loop") && out.contains("Bash"), "{out}");
    assert!(!out.contains(SECRET), "transcript content leaked: {out}");
}

#[test]
fn token_spike_and_failure_runs_fire() {
    let dir = scratch("spike");
    let spike = transcript(&dir, &[call(0, "Read", r#"{"file":"a"}"#, 20_000)]);
    let (code, out) = once(&[spike.to_str().unwrap()], &dir);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("spike"), "{out}");

    let failing: Vec<String> =
        (0..5).flat_map(|i| [call(i, "Edit", &format!(r#"{{"n":{i}}}"#), 50), result(i, true)]).collect();
    let fails = transcript(&dir, &failing);
    let (code, out) = once(&[fails.to_str().unwrap()], &dir);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("failures"), "{out}");
}

#[test]
fn thresholds_are_configurable() {
    let dir = scratch("thresholds");
    let three = transcript(&dir, &repeated(3));
    assert_eq!(once(&[three.to_str().unwrap(), "--loop", "3"], &dir).0, 1);
    let small = transcript(&dir, &[call(0, "Read", r#"{"file":"a"}"#, 500)]);
    assert_eq!(once(&[small.to_str().unwrap(), "--spike", "400"], &dir).0, 1);
}

#[test]
fn an_unknown_transcript_format_is_an_error_not_silence() {
    let dir = scratch("unknown");
    let path = dir.join("other.jsonl");
    fs::write(&path, "{\"event\":\"x\"}\n{\"event\":\"y\"}\n").unwrap();
    assert_eq!(once(&[path.to_str().unwrap()], &dir).0, 2);
}

fn autostart_entry(home: &Path) -> PathBuf {
    let dir = if cfg!(target_os = "macos") { home.join("Library/LaunchAgents") } else { home.join(".config/systemd/user") };
    fs::create_dir_all(&dir).unwrap();
    dir.join("com.example.planted.plist")
}

/// Start following `path`; returns once glassbox reports it is watching.
fn follow(path: &Path, home: &Path, out: &Path, extra: &[&str]) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .arg("watch").arg(path).arg("--home").arg(home).arg("--out").arg(out).args(extra)
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("watching"), "unexpected first line: {line}");
    child
}

fn wait_for_capture(out: &Path) -> PathBuf {
    let start = Instant::now();
    loop {
        if let Some(dir) = fs::read_dir(out).ok().and_then(|mut d| d.find_map(|e| e.ok().map(|e| e.path()))) {
            if dir.join("trigger.json").exists() && dir.join("persist.json").exists() {
                return dir;
            }
        }
        assert!(start.elapsed() < Duration::from_secs(15), "no capture written");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_capture_holds_the_trigger_and_what_changed_since_watching_began_but_no_content() {
    let (dir, home, out) = (scratch("capture"), scratch("capture-home"), scratch("capture-out"));
    let path = transcript(&dir, &[call(0, "Read", r#"{"file":"a"}"#, 50)]);
    let mut child = follow(&path, &home, &out, &[]);
    fs::write(autostart_entry(&home), "run at login").unwrap();
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all((repeated(4).join("\n") + "\n").as_bytes()).unwrap();
    drop(f);
    let capture = wait_for_capture(&out);
    child.kill().unwrap();
    child.wait().unwrap();
    let trigger = fs::read_to_string(capture.join("trigger.json")).unwrap();
    let persist = fs::read_to_string(capture.join("persist.json")).unwrap();
    assert!(trigger.contains("\"kind\":\"loop\"") && trigger.contains("\"tool\":\"Bash\""), "{trigger}");
    assert!(persist.contains("\"change\":\"added\"") && persist.contains("com.example.planted.plist"), "{persist}");
    for entry in fs::read_dir(&capture).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap_or_default();
        assert!(!text.contains(SECRET), "transcript content in capture: {text}");
    }
}

#[test]
fn history_already_in_the_transcript_does_not_fire_when_following() {
    let (dir, home, out) = (scratch("history"), scratch("history-home"), scratch("history-out"));
    let path = transcript(&dir, &repeated(6));
    let mut child = follow(&path, &home, &out, &[]);
    std::thread::sleep(Duration::from_millis(1500));
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "a trigger fired on history");
}

/// The process state letter (T = stopped): /proc on Linux, where minimal systems lack ps.
fn process_state(pid: &str) -> String {
    if cfg!(target_os = "linux") {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat[stat.rfind(')').unwrap() + 2..].chars().take(1).collect()
    } else {
        String::from_utf8(Command::new("ps").args(["-o", "stat=", "-p", pid]).output().unwrap().stdout).unwrap()
    }
}

#[test]
fn pause_stops_the_agent_process_and_its_tree_is_captured() {
    let (dir, home, out) = (scratch("pause"), scratch("pause-home"), scratch("pause-out"));
    let mut agent = Command::new("sleep").arg("60").spawn().unwrap();
    let pid = agent.id().to_string();
    let path = transcript(&dir, &[call(0, "Read", r#"{"file":"a"}"#, 50)]);
    let mut child = follow(&path, &home, &out, &["--pid", &pid, "--pause"]);
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all((repeated(4).join("\n") + "\n").as_bytes()).unwrap();
    drop(f);
    let capture = wait_for_capture(&out);
    std::thread::sleep(Duration::from_millis(300));
    let stat = process_state(&pid);
    let _ = Command::new("kill").args(["-CONT", &pid]).status();
    agent.kill().unwrap();
    agent.wait().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let tree = fs::read_to_string(capture.join("processes.txt")).unwrap();
    assert!(tree.lines().any(|l| l.starts_with(&format!("{pid}\t")) && l.ends_with("sleep")), "{tree}");
    assert!(stat.trim_start().starts_with('T'), "agent not stopped: {stat:?}");
}

#[test]
fn pause_is_refused_with_once() {
    let dir = scratch("pause-once");
    let path = transcript(&dir, &repeated(4));
    assert_eq!(once(&[path.to_str().unwrap(), "--pid", "1", "--pause"], &dir).0, 2);
}

// Review of the first version.

#[test]
fn one_response_split_over_several_lines_spikes_once() {
    let dir = scratch("split");
    let part = |block: &str| {
        format!(r#"{{"type":"assistant","message":{{"id":"msg_1","role":"assistant","content":[{block}],"usage":{{"output_tokens":20000}}}}}}"#)
    };
    let path = transcript(&dir, &[part(r#"{"type":"thinking","thinking":"x"}"#), part(r#"{"type":"text","text":"y"}"#), part(r#"{"type":"text","text":"z"}"#)]);
    let (code, out) = once(&[path.to_str().unwrap()], &dir);
    assert_eq!(code, 1);
    assert_eq!(out.matches("trigger spike").count(), 1, "{out}");
}

#[test]
fn a_planted_capture_directory_is_never_written_through() {
    let (dir, out) = (scratch("plant"), scratch("plant-out"));
    let victim = dir.join("victim");
    fs::write(&victim, "keep me").unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for s in now..now + 30 {
        let d = out.join(format!("{s}-1-loop"));
        fs::create_dir_all(&d).unwrap();
        for f in ["trigger.json", "persist.json"] {
            std::os::unix::fs::symlink(&victim, d.join(f)).unwrap();
        }
    }
    let path = transcript(&dir, &repeated(4));
    let (code, _) = once(&[path.to_str().unwrap(), "--out", out.to_str().unwrap()], &dir);
    assert_eq!(code, 1);
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");
}

#[test]
fn another_users_process_counts_as_alive() {
    // pid 1 belongs to root: signalling it fails with EPERM for an unprivileged user.
    if String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout).unwrap().trim() != "0" {
        assert!(glassbox::watch::alive(1));
    }
}

#[test]
fn a_character_split_across_two_reads_is_reassembled() {
    let dir = scratch("utf8");
    let path = dir.join("t.jsonl");
    fs::write(&path, "").unwrap();
    let mut follower = glassbox::watch::Follower::at_end(&path).unwrap();
    let line = "{\"type\":\"user\",\"message\":{\"content\":\"é\"}}\n".as_bytes();
    let cut = line.iter().position(|b| *b == 0xC3).unwrap() + 1;
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&line[..cut]).unwrap();
    assert!(follower.new_lines().unwrap().is_empty());
    f.write_all(&line[cut..]).unwrap();
    assert_eq!(follower.new_lines().unwrap(), vec![String::from_utf8(line[..line.len() - 1].to_vec()).unwrap()]);
}

#[test]
fn a_transcript_replaced_by_rename_is_followed() {
    let dir = scratch("rename");
    let path = dir.join("t.jsonl");
    fs::write(&path, "old\n").unwrap();
    let mut follower = glassbox::watch::Follower::at_end(&path).unwrap();
    let tmp = dir.join("t.tmp");
    fs::write(&tmp, "new\n").unwrap();
    fs::rename(&tmp, &path).unwrap();
    assert_eq!(follower.new_lines().unwrap(), vec!["new".to_string()]);
}

#[test]
fn trigger_line_numbers_are_transcript_line_numbers_when_following() {
    let (dir, home, out) = (scratch("lines"), scratch("lines-home"), scratch("lines-out"));
    let history: Vec<String> = (0..5).map(|i| call(100 + i, "Read", &format!(r#"{{"n":{i}}}"#), 50)).collect();
    let path = transcript(&dir, &history);
    let mut child = follow(&path, &home, &out, &[]);
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all((repeated(4).join("\n") + "\n").as_bytes()).unwrap();
    drop(f);
    let capture = wait_for_capture(&out);
    child.kill().unwrap();
    child.wait().unwrap();
    // Lines 6..13 are call/result pairs; the fourth identical call is line 12.
    assert!(fs::read_to_string(capture.join("trigger.json")).unwrap().contains("\"line\":12"));
}

#[test]
fn tool_names_are_escaped_once_in_trigger_json() {
    let (dir, out) = (scratch("toolname"), scratch("toolname-out"));
    let lines: Vec<String> = (0..4).map(|i| call(i, "mcp__x\\\"y", "{}", 50)).collect();
    let path = transcript(&dir, &lines);
    assert_eq!(once(&[path.to_str().unwrap(), "--out", out.to_str().unwrap()], &dir).0, 1);
    let capture = fs::read_dir(&out).unwrap().next().unwrap().unwrap().path();
    let trigger = fs::read_to_string(capture.join("trigger.json")).unwrap();
    assert!(trigger.contains(r#""tool":"mcp__x\"y""#), "{trigger}");
}

#[test]
fn a_first_line_still_being_written_is_not_an_unknown_format() {
    let (dir, home, out) = (scratch("partial"), scratch("partial-home"), scratch("partial-out"));
    let path = dir.join("session.jsonl");
    fs::write(&path, r#"{"type":"assistant","message":{"content":[{"type":"text","text":"half"#).unwrap();
    let mut child = follow(&path, &home, &out, &[]);
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn watch_options_may_be_given_once() {
    let dir = scratch("dupes");
    let path = transcript(&dir, &repeated(1));
    assert_eq!(once(&[path.to_str().unwrap(), "--loop", "3", "--loop", "4"], &dir).0, 2);
}

/// The agent's open connections are listed when a trigger fires: here the test process
/// itself is the agent, holding a real loopback listener and an established connection.
#[test]
fn a_capture_lists_the_agents_open_connections() {
    let (dir, home, out) = (scratch("conns"), scratch("conns-home"), scratch("conns-out"));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _server = listener.accept().unwrap();
    let pid = std::process::id().to_string();
    let path = transcript(&dir, &[call(0, "Read", r#"{"file":"a"}"#, 50)]);
    let mut child = follow(&path, &home, &out, &["--pid", &pid]);
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all((repeated(4).join("\n") + "\n").as_bytes()).unwrap();
    drop(f);
    let capture = wait_for_capture(&out);
    child.kill().unwrap();
    child.wait().unwrap();
    let conns = fs::read_to_string(capture.join("connections.txt")).unwrap();
    assert!(conns.starts_with("# "), "no point-in-time note: {conns}");
    let rows: Vec<Vec<&str>> = conns.lines().filter(|l| l.starts_with(&format!("{pid}\t"))).map(|l| l.split('\t').collect()).collect();
    let local = format!("127.0.0.1:{port}");
    assert!(rows.iter().any(|r| r[1] == "TCP" && r[2] == local && r[4] == "LISTEN"), "{conns}");
    assert!(rows.iter().any(|r| r[1] == "TCP" && r[3] == local && r[4] == "ESTABLISHED"), "{conns}");
}

#[test]
fn a_capture_runs_no_command_named_by_the_watched_repository() {
    // The watched agent can write .git/config: git status must not run its fsmonitor or filters.
    let dir = scratch("norun");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    let git = |args: &[&str]| {
        let ok = Command::new("git").arg("-C").arg(&repo).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args).status().unwrap();
        assert!(ok.success(), "git {args:?}");
    };
    fs::create_dir_all(&repo).unwrap();
    git(&["init", "-q"]);
    fs::write(repo.join(".gitattributes"), "a filter=x\n").unwrap();
    fs::write(repo.join("a"), "one\n").unwrap();
    git(&["add", "a", ".gitattributes"]);
    git(&["commit", "-qm", "init"]);
    let script = |name: &str| {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\ntouch {}\ncat\n", dir.join(format!("{name}.ran")).display())).unwrap();
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        path.display().to_string()
    };
    git(&["config", "core.fsmonitor", &script("fsmonitor")]);
    git(&["config", "filter.x.clean", &script("clean")]);
    git(&["config", "filter.x.required", "true"]);
    // Same size, new content: git status hashes the file again, through the clean filter.
    fs::write(repo.join("a"), "two\n").unwrap();
    let path = transcript(&dir, &repeated(4));
    let out = dir.join("out");
    let (code, _) = once(&[path.to_str().unwrap(), "--out", out.to_str().unwrap(), "--repo", repo.to_str().unwrap()], &home);
    assert_eq!(code, 1);
    assert!(!dir.join("fsmonitor.ran").exists(), "core.fsmonitor ran");
    assert!(!dir.join("clean.ran").exists(), "the clean filter ran");
    let capture = fs::read_dir(&out).unwrap().flatten().next().unwrap().path();
    let repos = fs::read_to_string(capture.join("repos.txt")).unwrap();
    assert!(repos.lines().any(|l| l == " M a"), "{repos}");
}

/// A repository with one commit, a script that leaves NAME.ran when run, and one capture of it.
struct Watched {
    dir: PathBuf,
    repo: PathBuf,
}

impl Watched {
    fn new(name: &str) -> Watched {
        let dir = scratch(name);
        let repo = dir.join("repo");
        fs::create_dir_all(repo.join("d")).unwrap();
        fs::create_dir_all(dir.join("home")).unwrap();
        let w = Watched { dir, repo };
        w.git(&["init", "-q"]);
        fs::write(w.repo.join(".gitattributes"), b"a filter=\xffx\nb filter=p=q\n").unwrap();
        for f in ["a", "b", "d/c"] {
            fs::write(w.repo.join(f), "one\n").unwrap();
        }
        w.git(&["add", "."]);
        w.git(&["commit", "-qm", "init"]);
        w
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git").arg("-C").arg(&self.repo).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// `then` is the script's last command: a filter copies its input with `cat`.
    fn script(&self, path: PathBuf, name: &str, then: &str) -> String {
        fs::write(&path, format!("#!/bin/sh\ntouch {}\n{then}\n", self.dir.join(format!("{name}.ran")).display())).unwrap();
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        path.display().to_string()
    }

    fn capture(&self) -> String {
        let path = transcript(&self.dir, &repeated(4));
        let out = self.dir.join("out");
        let (code, _) = once(&[path.to_str().unwrap(), "--out", out.to_str().unwrap(), "--repo", self.repo.to_str().unwrap()], &self.dir.join("home"));
        assert_eq!(code, 1);
        fs::read_to_string(fs::read_dir(&out).unwrap().flatten().next().unwrap().path().join("repos.txt")).unwrap()
    }

    fn ran(&self, name: &str) -> bool {
        self.dir.join(format!("{name}.ran")).exists()
    }
}

#[test]
fn a_capture_runs_no_filter_whatever_its_name() {
    // A name that is not UTF-8 must reach git unchanged; `-c` cannot carry a name that holds `=`.
    let w = Watched::new("filternames");
    let (bytes, equals) = (w.script(w.dir.join("f1"), "bytes", "cat"), w.script(w.dir.join("f2"), "equals", "cat"));
    let config = w.repo.join(".git/config");
    let mut text = fs::read(&config).unwrap();
    text.extend(b"[filter \"\xffx\"]\n\tclean = ");
    text.extend(format!("{bytes}\n[filter \"p=q\"]\n\tclean = {equals}\n").as_bytes());
    fs::write(&config, text).unwrap();
    for f in ["a", "b"] {
        fs::write(w.repo.join(f), "two\n").unwrap();
    }
    let repos = w.capture();
    assert!(!w.ran("bytes"), "the filter whose name is not UTF-8 ran");
    assert!(!w.ran("equals"), "the filter whose name holds = ran");
    // git before 2.31 has no way to switch the second one off, so its status is not read.
    assert!(repos.contains(" M a\n M b\n") || repos.contains("git status unavailable"), "{repos}");
}

#[test]
fn a_capture_runs_no_hook_of_the_watched_repository() {
    let w = Watched::new("indexhook");
    w.script(w.repo.join(".git/hooks/post-index-change"), "hook", "exit 0");
    // New times, same content: git status refreshes the index and would write it.
    let file = fs::File::options().write(true).open(w.repo.join("d/c")).unwrap();
    file.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)).unwrap();
    let repos = w.capture();
    assert!(!w.ran("hook"), "post-index-change ran");
    assert!(!repos.contains("unavailable"), "{repos}");
}

#[test]
fn a_capture_fetches_nothing_for_the_watched_repository() {
    // A partial clone with a missing object: git status would run the remote's uploadpack command.
    let w = Watched::new("lazyfetch");
    let fetch = w.script(w.dir.join("f"), "fetch", "exit 1");
    w.git(&["config", "core.repositoryformatversion", "1"]);
    w.git(&["config", "extensions.partialClone", "o"]);
    w.git(&["config", "remote.o.promisor", "true"]);
    w.git(&["config", "remote.o.url", w.dir.join("none").to_str().unwrap()]);
    w.git(&["config", "remote.o.uploadpack", &fetch]);
    let tree = w.git(&["rev-parse", "HEAD:d"]);
    fs::remove_file(w.repo.join(".git/objects").join(&tree[..2]).join(&tree[2..])).unwrap();
    fs::remove_file(w.repo.join(".git/index")).unwrap();
    let repos = w.capture();
    assert!(!w.ran("fetch"), "the remote's uploadpack command ran");
    assert!(repos.contains("git status unavailable"), "{repos}");
}
