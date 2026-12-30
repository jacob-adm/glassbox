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
        ("AIRFLOW__CORE__FERNET_KEY", "x9F8e7D6c5B4a3-x9F8e7D_c5B4a3x9F8e7D6c5B4a3=".into()), ("SERVICE_KEY", "0a1b2c3d-4e5f-6a7b-8c9d-0a1b2c3d4e5f".into()),
        ("STRIPE_KEY", token("sk_live_")), ("OPENAI_KEY", token("sk-proj-")), ("GITHUB_PAT", token("ghp_")), ("ANYTHING", token("glpat-")),
        ("TLS_KEY", format!("-----BEGIN {}-----\nMII", "PRIVATE KEY")), ("PEM", format!("-----BEGIN EC {}-----\nMII", "PRIVATE KEY")),
        ("CACHE", "cache.example:6380,password=x1=,ssl=True".into()), ("STORAGE", "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=eDE=;EndpointSuffix=example".into()),
        ("BUS", "Endpoint=sb://bus.example/;SharedAccessKeyName=n;SharedAccessKey=eDE=".into()),
        ("NOTIFY", format!("https://hooks.slack.{}/T0/B0/x1", "com/services")), ("FEED", "https://feed.example/list?page=1&token=x1".into()),
        ("REPO", format!("https://{}@github.com/acme/app.git", token("ghp_"))), ("INDEX", format!("https://{body}:@pypi.example/acme/")), ("DB", "libsql://db.example?authToken=x1".into()),
        ("APP_KEY", "base64:x9F8e7D6c5B4a3x9F8e7D6c5B4a3x9F8e7D6c5B4a3x=".into()), ("MAILGUN_KEY", token("key-")), ("DSN", "host=db user=app password=#x1".into()), ("DSN", "Server=db;User Id=app;Password=,x1;".into()),
        ("TOKEN_SIGNING_KEY", "0123456789ABCDEF".into()), ("JWT_SECRET_SIGNING_KEY", "1234567890123456".into()), ("PGPASSWORD", "arn:x1".into()), ("CONFIG", r#"{"redis://:x1@cache:6379":{"db":0}}"#.into()), ("ENCRYPTION_KEY", "0123456789ABCDEF".into()), ("API_KEY", "1234567890123456".into()), ("API_KEY", "A62AE125BBBFBB96A6E042EC925CC1CCED3D1561".into()),
        ("CONFIG", r#"{"DBPassword":"x1"}"#.into()), ("CONFIG", r#"{"JWTSecret":"x1"}"#.into()), ("CONFIG", r#"{"clientsecret":"x1","identitytoken":"x1"}"#.into()), ("APP_CREDENTIALS", r#"{"user":"a"}"#.into()),
        ("SIGNALR", "Endpoint=https://x.example;AccessKey=eDE=;Version=1.0;".into()), ("PEM", format!("-----BEGIN PGP {} BLOCK-----", "PRIVATE KEY")),
        ("NOTIFY", format!("https://discord.{}/1/x1", "com/api/v10/webhooks")), ("ANYTHING", format!("Bearer {}", token("sk-"))), ("ANYTHING", format!("\"{}\"", token("sk-"))),
        ("DOCKER_AUTH_CONFIG", r#"{"auths":{"registry.example":{"auth":"YTp4MQ=="}}}"#.into()), ("CONFIG", r#"{"passwords":["x1"]}"#.into()), ("CONFIG", r#"{"password":12345678}"#.into()),
        ("CONFIG", r#"{"db":{"user":"app","password":"x1"}}"#.into()), ("CONFIG", r#"[{"clientSecret":"x1"}]"#.into()), ("CONFIG", r#"{"urls":["postgres://app:x1@db/app"]}"#.into()),
    ] {
        assert!(holds_secret(name, &value), "{name}={value}");
    }
    for (name, value) in [
        ("COMPASS", "north"), ("SSH_PUBLIC_KEY", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"), ("JWT_PUBLIC_KEY", "MFkwEwYHKoZIzj0CAQYIKoZIzj0D"), ("CERT", "-----BEGIN CERTIFICATE-----"),
        ("CACHE_KEY", "orders2026orders2026orders"), ("CACHE_KEY", "orders"), ("S3_KEY", "releases/2026/build12"), ("RELEASE_KEY", "build-2026-12-30-production-eu-1"), ("SORT_KEY", "name"), ("SORT_KEY", "created_at"), ("PRIMARY_KEY", "id"), ("API_KEY_FILE", "/run/secrets/key"), ("FILE_PAT", "*.log"),
        ("SKIN", "sk-dark"), ("LOCALE", "sk-SK"), ("IMAGE", "npm_builder"), ("CONFIG", r#"{"password":"","user":"app"}"#), ("CONFIG", r#"{"passwordMinLength":8,"requirePassword":true}"#),
        ("SWIFT_SIGNING_KEY", "A62AE125BBBFBB96A6E042EC925CC1CCED3D1561"), ("GIT_SIGNING_KEY", "3AA5C34371567BD2"), ("KMS_SIGNING_KEY", "arn:aws:kms:us-east-1:111122223333:key/1"), ("JWT_SIGNING_KEY", "alias/jwt"),
        ("HOSTNAME", "pypi-server-6b7f9c8d5-xk2lp"), ("HOSTNAME", "sk-server-6b7f9c8d5-xk2lp"), ("PUSHER_APP_KEY", "0a1b2c3d4e5f6a7b8c9d"), ("TURNSTILE_SITE_KEY", "1x00000000000000000000AA"),
        ("PROXY_PASS", "backend:8080"), ("RESET_URL", "https://app.example/reset?token={token}"), ("STEP_KEY", "buildlinux64"), ("KMS_KEY", "1234abcd-12ab-34cd-56ef-1234567890ab"), ("CONSUL_KEY", "config/service1/prod"),
        ("CONFIG", r#"{"max_tokens":4096,"input_cost_per_token":0.000003}"#), ("CONFIG", r#"{"pad_token_id":0,"accessTokenLifetime":3600}"#),
        ("CONFIG", r#"{"client_id":"web","token_endpoint_auth_method":"client_secret_basic"}"#), ("CONFIG", r#"{"tls":[{"secretName":"app-tls"}]}"#),
        ("CONFIG", r#"{"projectId":"p","apiKey":"AIza0a1b2c3d4e5f6a7b8c9d"}"#), ("CONFIG", r#"{"stop_tokens":["</s>"]}"#),
        ("CONFIG", "{not json"), ("DB_SECRET_ARN", "arn:aws:secretsmanager:us-east-1:111122223333:secret:db"), ("CONFIG", r#"{"url":"https://api.example","contact":"ops@example.com"}"#), ("LIST", r#"["a","b"]"#), ("CACHE", "cache.example:6380,ssl=True"), ("FEED", "https://feed.example/list?page=1"), ("DOCS", "https://hooks.slack.com/"),
    ] {
        assert!(!holds_secret(name, value), "{name}={value}");
    }
}

#[test]
fn a_long_value_is_judged_in_time() {
    let start = std::time::Instant::now();
    assert!(!holds_secret("X", &"=;,".repeat(1 << 20)));
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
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
fn a_list_of_services_that_cannot_be_used_is_an_error() {
    let home = scratch("services");
    let list = home.join("list");
    fs::write(&list, "NAMESPACE NAME\n").unwrap();
    let list = list.to_str().unwrap();
    for (args, wanted) in [
        (vec!["--cluster-services", list], "needs --public"),
        (vec!["--public", "--cluster-services", list], "line 1 is not"),
        (vec!["--public", "--cluster-services", "/nowhere"], "/nowhere"),
        (vec!["--public", "--cluster-services", "-"], "the list is empty"),
    ] {
        let (code, out, err) = workload(&home, &[], &args);
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        assert!(err.contains(wanted), "{args:?}: {err}");
    }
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
