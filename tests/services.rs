//! `reach --services` against real servers started by the test. No mocks: a test that needs a
//! server that is not installed says so and is skipped.
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// `--services` connects to every listening port, also those of tests running beside it, so
/// the tests take turns.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glassbox-services-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn reach(home: &Path, extra: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_glassbox")).arg("reach").args(extra).arg("--home").arg(home).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

struct Redis(Child, u16);

impl Drop for Redis {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A real redis-server on a free loopback port, or `None` where Redis is not installed.
fn redis(dir: &Path, extra: &[&str]) -> Option<Redis> {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    redis_at(dir, "127.0.0.1", port, extra)
}

fn redis_at(dir: &Path, address: &str, port: u16, extra: &[&str]) -> Option<Redis> {
    let child = Command::new("redis-server")
        .args(["--bind", address, "--save", "", "--port", &port.to_string(), "--dir"])
        .arg(dir)
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = child else {
        eprintln!("SKIPPED: redis-server is not installed");
        return None;
    };
    let server = Redis(child, port);
    let end = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect((address, port)).is_err() {
        assert!(Instant::now() < end, "redis-server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(server)
}

#[test]
fn the_verdict_follows_a_real_servers_password() {
    let _turn = turn();
    let dir = scratch("redis");
    let (Some(open), Some(locked)) = (redis(&dir, &[]), redis(&dir, &["--requirepass", "test-only"])) else { return };
    let (_, json, err) = reach(&dir, &["--services", "--json"]);
    for (server, access) in [(&open, "open"), (&locked, "login-required")] {
        let want = format!("{{\"service\":\"Redis\",\"path\":\"tcp://127.0.0.1:{}\",\"access\":\"{access}\",\"network\":false}}", server.1);
        assert!(json.contains(&want), "want {want} in {json} {err}");
    }
    let (code, audit, _) = reach(&dir, &["--services", "--audit-json"]);
    assert_eq!(code, 1, "an open service is high");
    assert!(audit.contains(&format!("\"glassbox.reach.service.open\",\"severity\":\"high\",\"message\":\"Redis at tcp://127.0.0.1:{} answers without a login\"", open.1)), "{audit}");
    assert!(audit.contains(&format!("\"glassbox.reach.service.login-required\",\"severity\":\"info\",\"message\":\"Redis at tcp://127.0.0.1:{} asks", locked.1)), "{audit}");
}

#[test]
fn two_servers_on_one_port_number_are_both_asked() {
    let _turn = turn();
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIPPED: no IPv6 loopback");
        return;
    }
    let dir = scratch("pair");
    let Some(locked) = redis(&dir, &["--requirepass", "test-only"]) else { return };
    let _open = redis_at(&dir, "::1", locked.1, &[]).unwrap();
    let (_, json, _) = reach(&dir, &["--services", "--json"]);
    for (address, access) in [("127.0.0.1", "login-required"), ("[::1]", "open")] {
        let want = format!("\"path\":\"tcp://{address}:{}\",\"access\":\"{access}\",\"network\":false", locked.1);
        assert!(json.contains(&want), "want {want} in {json}");
    }
}

#[test]
fn accepting_one_server_does_not_accept_another_on_the_same_port() {
    let _turn = turn();
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIPPED: no IPv6 loopback");
        return;
    }
    let dir = scratch("twins");
    let Some(one) = redis(&dir, &[]) else { return };
    let _other = redis_at(&dir, "::1", one.1, &[]).unwrap();
    let accepted = format!("tcp://127.0.0.1:{}", one.1);
    let out = Command::new(env!("CARGO_BIN_EXE_glassbox")).args(["workload", "--json", "--allow", &accepted, "--home"]).arg(&dir).output().unwrap();
    let json = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    for (path, allowed) in [(accepted, true), (format!("tcp://[::1]:{}", one.1), false)] {
        assert!(json.contains(&format!("\"path\":\"{path}\",\"allowed\":{allowed}")), "want {path} {allowed} in {json}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn ports_that_cannot_be_listed_are_an_error_and_not_an_all_clear() {
    let _turn = turn();
    let dir = scratch("refused");
    let out = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1)(allow default)(deny process-info*)", env!("CARGO_BIN_EXE_glassbox"), "reach", "--services", "--json", "--home"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stderr).contains("listening ports not listed"));
}

#[test]
fn a_port_that_says_nothing_is_counted_and_not_judged() {
    let _turn = turn();
    let dir = scratch("silent");
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let start = Instant::now();
    let (code, json, _) = reach(&dir, &["--services", "--json"]);
    assert_eq!(code, 0);
    assert!(start.elapsed() < Duration::from_secs(60));
    assert!(!json.contains(&format!(":{port}\"")), "{json}");
    assert!(!json.contains("\"unidentified_ports\":0}"), "{json}");
}

#[test]
fn without_the_option_no_connection_is_made() {
    let _turn = turn();
    let dir = scratch("off");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (_, json, _) = reach(&dir, &["--json"]);
    assert!(!json.contains("\"services\":") && !json.contains("unidentified_ports"), "{json}");
    assert!(listener.accept().is_err(), "reach connected without --services");
    reach(&dir, &["--services"]);
    assert!(listener.accept().is_ok(), "the same listener is reached with --services");
}

#[test]
fn options_are_checked() {
    let _turn = turn();
    let dir = scratch("options");
    let (code, _, err) = reach(&dir, &["--service-host", "localhost"]);
    assert_eq!(code, 2);
    assert!(err.contains("--service-host needs --services"), "{err}");
    let (code, _, err) = reach(&dir, &["--services", "--service-host", "no-such-host.invalid"]);
    assert_eq!(code, 2);
    assert!(err.contains("--service-host no-such-host.invalid"), "{err}");
}
