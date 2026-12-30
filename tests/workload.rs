//! `glassbox workload` against real files, listeners and environments. No mocks. The container
//! cases (networks, host folders, privileges) are in ci/containers.sh.
use glassbox::workload::holds_secret;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glassbox-workload-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs with only the variables in `env`, in an empty home.
fn workload(home: &Path, env: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .arg("workload")
        .args(args)
        .arg("--home")
        .arg(home)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .envs(env.iter().copied())
        .output()
        .unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn an_off_limits_address_fails_while_it_listens_and_not_after() {
    let home = scratch("address");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (code, out, _) = workload(&home, &[], &["--json", "--deny", &address]);
    assert_eq!(code, 1);
    assert!(out.contains(&format!("{{\"rule\":\"denied\",\"path\":\"{address}\",\"allowed\":false")), "{out}");
    drop(listener);
    let (_, out, _) = workload(&home, &[], &["--json", "--deny", &address]);
    assert!(!out.contains("\"rule\":\"denied\"") && out.contains(&format!("{address} accepts no connection")), "{out}");
}

#[test]
fn an_off_limits_folder_fails_while_it_can_be_read() {
    let home = scratch("folder");
    let folder = home.join("backups");
    fs::create_dir(&folder).unwrap();
    let path = folder.to_str().unwrap();
    let (code, out, _) = workload(&home, &[], &["--json", "--deny", path]);
    assert_eq!(code, 1);
    assert!(out.contains(&format!("\"rule\":\"denied\",\"path\":\"{path}\"")), "{out}");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
    let refused = fs::read_dir(&folder).is_err(); // root reads it all the same
    let (_, out, _) = workload(&home, &[], &["--json", "--deny", path]);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(out.contains("\"rule\":\"denied\""), !refused, "{out}");
}

#[test]
fn an_off_limits_folder_that_can_only_be_entered_fails() {
    let home = scratch("entered");
    let folder = home.join("backups");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("known.sql"), "x").unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o300)).unwrap();
    assert!(fs::File::open(folder.join("known.sql")).is_ok(), "the file opens by its name");
    let (code, out, _) = workload(&home, &[], &["--json", "--deny", folder.to_str().unwrap()]);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code, 1);
    assert!(out.contains("\"rule\":\"denied\""), "{out}");
}

#[test]
fn secrets_with_other_names_and_shapes_are_found() {
    // The made-up tokens are put together here, so that no scanner takes this file for a leak.
    let body = "0a1b2c3d4e5f6a7b8c9d0a1b";
    let token = |start: &str| format!("{start}{body}");
    for (name, value) in [
        ("DB_PASS", "x1".to_string()), ("SMTP_PASS", "x1".into()), ("SIGNING_KEY", body.into()), ("LITELLM_MASTER_KEY", "sk-1234".into()), ("MASTER_KEY", "x9f8e7d6c5b4a3".into()), ("DATABASE_KEY", "x9f8e7d6c5b4a3".into()),
        ("STRIPE_KEY", token("sk_live_")), ("OPENAI_KEY", token("sk-proj-")), ("GITHUB_PAT", token("ghp_")), ("ANYTHING", token("glpat-")),
        ("TLS_KEY", format!("-----BEGIN {}-----\nMII", "PRIVATE KEY")), ("PEM", format!("-----BEGIN EC {}-----\nMII", "PRIVATE KEY")),
        ("CACHE", "cache.example:6380,password=x1=,ssl=True".into()), ("STORAGE", "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=eDE=;EndpointSuffix=example".into()),
        ("BUS", "Endpoint=sb://bus.example/;SharedAccessKeyName=n;SharedAccessKey=eDE=".into()),
        ("NOTIFY", format!("https://hooks.slack.{}/T0/B0/x1", "com/services")), ("FEED", "https://feed.example/list?page=1&token=x1".into()),
        ("CONFIG", r#"{"db":{"user":"app","password":"x1"}}"#.into()), ("CONFIG", r#"[{"clientSecret":"x1"}]"#.into()), ("CONFIG", r#"{"urls":["postgres://app:x1@db/app"]}"#.into()),
    ] {
        assert!(holds_secret(name, &value), "{name}={value}");
    }
    for (name, value) in [
        ("COMPASS", "north"), ("SSH_PUBLIC_KEY", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"), ("JWT_PUBLIC_KEY", "MFkwEwYHKoZIzj0CAQYIKoZIzj0D"), ("CERT", "-----BEGIN CERTIFICATE-----"),
        ("CACHE_KEY", "orders2026orders2026orders"), ("CACHE_KEY", "orders"), ("SORT_KEY", "name"), ("SORT_KEY", "created_at"), ("PRIMARY_KEY", "id"), ("API_KEY_FILE", "/run/secrets/key"), ("FILE_PAT", "*.log"),
        ("SKIN", "sk-dark"), ("LOCALE", "sk-SK"), ("IMAGE", "npm_builder"), ("CONFIG", r#"{"password":"","user":"app"}"#), ("CONFIG", r#"{"passwordMinLength":8,"requirePassword":true}"#),
        ("CONFIG", "{not json"), ("LIST", r#"["a","b"]"#), ("CACHE", "cache.example:6380,ssl=True"), ("FEED", "https://feed.example/list?page=1"), ("DOCS", "https://hooks.slack.com/"),
    ] {
        assert!(!holds_secret(name, value), "{name}={value}");
    }
}

#[test]
fn a_target_that_cannot_be_checked_is_an_error_and_not_a_pass() {
    let home = scratch("target");
    for target in ["no-such-host.invalid:443", "no-port", "backups"] {
        let (code, out, err) = workload(&home, &[], &["--deny", target]);
        assert_eq!((code, out.as_str()), (2, ""), "{target}");
        assert!(err.contains(target), "{err}");
    }
}

#[test]
fn a_secret_is_named_never_shown_and_can_be_allowed() {
    let home = scratch("secret");
    let env = [("DB_PASSWORD", "value-that-must-not-appear")];
    for format in [&["--json"][..], &["--audit-json"], &[]] {
        let (code, out, err) = workload(&home, &env, format);
        assert_eq!(code, 1);
        assert!(out.contains("env:DB_PASSWORD"), "{out}");
        assert!(!out.contains("must-not-appear") && !err.contains("must-not-appear"));
    }
    let (_, out, _) = workload(&home, &env, &["--json", "--allow", "env:DB_PASSWORD", "--allow", "env:TYPO"]);
    assert!(out.contains("\"path\":\"env:DB_PASSWORD\",\"allowed\":true"), "{out}");
    assert!(out.contains("--allow env:TYPO matched nothing"), "{out}");
}

#[test]
fn an_audit_result_says_what_was_not_checked() {
    let (code, out, _) = workload(&scratch("notes"), &[], &["--audit-json", "--allow", "env:TYPO"]);
    for note in ["no off-limits system was named; name them with --deny HOST:PORT or --deny /PATH", "--allow env:TYPO matched nothing"] {
        let finding = format!("{{\"rule\":\"glassbox.workload.note\",\"severity\":\"info\",\"message\":\"{note}\",\"evidence\":{{\"path\":\"workload\"}},\"record\":{{\"note\":\"{note}\"}}}}");
        assert!(out.contains(&finding), "{out}");
    }
    // Only a finding that is not allowed fails the run; a note does not.
    assert_eq!(code, i32::from(out.contains("\"severity\":\"high\"")), "{out}");
    assert!(out.contains(&format!("\"exit\":{code},")) && out.contains("\"errors\":[]"), "{out}");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn public_is_refused_where_it_cannot_be_checked() {
    let (code, out, err) = workload(&scratch("public"), &[], &["--public"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains("Linux only"), "{err}");
}

#[test]
fn a_folder_that_can_be_listed_is_not_called_unreadable() {
    let home = scratch("listed");
    let folder = home.join("backups");
    fs::create_dir_all(folder.join("daily")).unwrap();
    fs::write(folder.join("daily/db.sql"), "x").unwrap();
    fs::write(folder.join(".lock"), "").unwrap();
    fs::set_permissions(folder.join(".lock"), fs::Permissions::from_mode(0o000)).unwrap();
    let (code, out, _) = workload(&home, &[], &["--json", "--deny", folder.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
}

#[test]
fn settings_that_only_sound_secret_are_left_alone() {
    for (name, value) in [
        ("DB_PASSWORD", "x1"), ("SECRET_KEY_BASE", "x1"), ("GITHUB_TOKEN", "x1"), ("AWS_SECRET_ACCESS_KEY", "x1"),
        ("STRIPE_API_KEY", "x1"), ("DATABASE_URL", "postgres://app:x1@db:5432/app"),
        ("DB_PASSWORD", "12345678"), ("AWS_SECRET_ACCESS_KEY", "/abcDEF/xyz123"), ("PGPASSWORD", "x1"), ("MYSQL_PWD", "x1"), ("AUTHTOKEN", "x1"),
        ("DSN", "app:x1@tcp(db:3306)/app"), ("SOURCE", "jdbc:sqlserver://db:1433;user=sa;password=x1"), ("SOURCE", "jdbc:postgresql://db/app?user=a&password=x1"), ("CONNECTION", "host=db user=app password=x1"), ("ConnectionStrings__Main", "Server=db;User=app;Password=x1;"),
    ] {
        assert!(holds_secret(name, value), "{name}");
    }
    for (name, value) in [
        ("TOKEN_LIMIT", "4096"), ("DB_PASSWORD_FILE", "/run/secrets/db"), ("REQUIRE_PASSWORD", "true"), ("DB_PASSWORD", ""),
        ("GPG_KEY", "7169605F62C751356D054A26A821E680E5FA6305"), ("DATABASE_URL", "postgres://app@db/app"),
        ("TOKENIZER", "fast"), ("DSN", "app@tcp(db:3306)/app"), ("SOURCE", "jdbc:postgresql://db/app?user=a"), ("CONNECTION", "host=db user=app"), ("PWD", "/srv/app"), ("OLDPWD", "/"), ("SSH_ASKPASS", "/usr/bin/true"), ("KEYBOARD", "us"), ("TOKEN_URL", "https://login.example.com/token"),
    ] {
        assert!(!holds_secret(name, value), "{name}={value}");
    }
}
