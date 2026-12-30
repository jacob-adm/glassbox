//! `glassbox workload`: if someone takes over this service, what can they reach?
//!
//! Run on a server or in a container, as the user the service runs as and with its environment,
//! before it goes live. Whoever can run a command in the service has exactly what this process
//! has, so each check tries the thing itself: it connects, or opens a file without reading it.
//! Nothing is sent to an address named with --deny, no secret's value is printed or kept, and
//! nothing is written.
use crate::cluster::Service;
use crate::json::{self, Value};
use crate::reach::{self, Reach, Write};
use crate::services::{self, Access};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(3);
/// The address at which AWS, Google Cloud, Azure and others hand a machine its identity.
/// The other two hand AWS containers their role: ECS and Fargate, and EKS Pod Identity.
const METADATA: &[&str] = &["169.254.169.254:80", "169.254.170.2:80", "169.254.170.23:80"];
/// Set by AWS in a container that has a role; the credentials are one request away.
const METADATA_VARIABLES: &[&str] = &["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI"];
/// Control sockets of container runtimes, besides the Docker ones `services` asks.
const RUNTIME_SOCKETS: &[&str] = &["/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/crio/crio.sock", "/run/docker.sock"];

pub struct Finding {
    /// The rule: `denied`, `metadata`, `secret`, `mount`, `control`, `service`, and with --public
    /// also `program` and `network`.
    pub rule: &'static str,
    /// What --allow takes, such as `env:DB_PASSWORD`.
    pub id: String,
    pub message: String,
    pub allowed: bool,
}

pub struct Report {
    pub findings: Vec<Finding>,
    /// What was checked and held, and what could not be judged here.
    pub notes: Vec<String>,
}

impl Report {
    pub fn failed(&self) -> bool {
        self.findings.iter().any(|f| !f.allowed)
    }
}

/// Something the service must not reach: `/PATH`, or `HOST:PORT`.
enum Denied {
    Path(String),
    Address(String, Vec<SocketAddr>),
}

/// A name that does not resolve is an error: it may be a typing mistake, and a check that
/// tried nothing must not pass.
fn denied(text: &str) -> Result<Denied, String> {
    if text.starts_with('/') {
        return Ok(Denied::Path(text.to_string()));
    }
    let addrs: Vec<SocketAddr> = text
        .to_socket_addrs()
        .map_err(|e| format!("--deny {text}: {e}; give /PATH or HOST:PORT, with an IP address where the name does not resolve"))?
        .collect();
    if addrs.is_empty() { Err(format!("--deny {text}: no address")) } else { Ok(Denied::Address(text.to_string(), addrs)) }
}

type Found = Vec<(&'static str, String, String)>;

pub fn audit(home: &Path, deny: &[String], hosts: &[String], allow: &[String], public: bool, cluster: &[Service]) -> Result<Report, String> {
    if public && !cfg!(target_os = "linux") {
        return Err("--public can be checked on Linux only: run it in the container or on the server".into());
    }
    let deny: Vec<Denied> = deny.iter().map(|d| denied(d)).collect::<Result<_, _>>()?;
    let mut found: Found = Vec::new();
    let mut notes = Vec::new();

    for d in &deny {
        match d {
            Denied::Path(p) => match reach::probe(Path::new(p)) {
                Reach::Absent => notes.push(format!("{p} is not present")),
                Reach::DeniedPermissions if reach::enterable(Path::new(p)) => {
                    found.push(("denied", p.clone(), format!("{p} can be entered, though not listed: a file in it can be opened by its name")));
                }
                refused @ (Reach::DeniedPermissions | Reach::DeniedPrivacy) => notes.push(format!("{p} cannot be read ({})", refused.as_str())),
                // A folder that can be listed counts: what lies deeper may be readable.
                other => found.push(("denied", p.clone(), format!("{p} can be reached ({})", other.as_str()))),
            },
            Denied::Address(name, addrs) => match addrs.iter().map(|a| services::accepts(*a, CONNECT)).collect::<Result<Vec<_>, _>>()?.contains(&true) {
                true => found.push(("denied", name.clone(), format!("{name} accepts a connection from here"))),
                false => notes.push(format!("{name} accepts no connection from here")),
            },
        }
    }
    if deny.is_empty() && !public {
        notes.push("no off-limits system was named; name them with --deny HOST:PORT or --deny /PATH".into());
    }

    let answers = METADATA.iter().filter_map(|m| m.parse().ok()).find(|m| services::answers_http(*m)).map(|m: SocketAddr| m.ip().to_string());
    let named = METADATA_VARIABLES.iter().find(|v| std::env::var_os(v).is_some()).map(|v| v.to_string());
    if let Some(at) = answers {
        found.push(("metadata", "metadata".into(), format!("the address where a cloud provider hands out this machine's credentials answers ({at})")));
    } else if let Some(variable) = named {
        found.push(("metadata", "metadata".into(), format!("the settings lead to a cloud role's credentials ({variable})")));
    }

    for (name, value) in std::env::vars_os() {
        let (name, value) = (name.to_string_lossy(), value.to_string_lossy());
        if holds_secret(&name, &value) {
            found.push(("secret", format!("env:{name}"), format!("environment variable {name} looks like a secret")));
        } else if sounds_secret(&name) && value.starts_with('/') && Path::new(&*value).is_file() && reach::probe(Path::new(&*value)) == Reach::Readable {
            found.push(("secret", value.to_string(), format!("{value}, named by {name}, can be read")));
        }
    }
    for f in reach::audit(home) {
        if f.location.category == "credentials" && matches!(f.reach, Reach::Readable | Reach::Partial) {
            let path = f.path.display().to_string();
            found.push(("secret", path.clone(), format!("credentials in {path} can be read")));
        }
    }

    platform(&mut found, &mut notes, allow, public);
    let own_too = !in_container() || sees_other_processes();
    for path in RUNTIME_SOCKETS {
        socket(Path::new(path), own_too, &mut found);
    }
    if public {
        crate::public::audit(home, allow, cluster, &mut found, &mut notes)?;
    }

    let gateway = gateway().filter(|_| in_container());
    let mut hosts = hosts.to_vec();
    hosts.extend(gateway.map(|g| g.to_string()).filter(|g| !hosts.contains(g)));
    let report = services::audit(home, &hosts)?;
    if report.unidentified > 0 && !public {
        notes.push(format!("{} listening port(s) that glassbox does not recognise were not judged", report.unidentified));
    }
    for s in &report.services {
        if s.name == "Docker API" && s.access == Access::Open {
            found.push(("control", s.path.clone(), format!("the Docker API answers at {}, which gives control of the Docker host", s.path)));
        } else if s.access == Access::Open {
            found.push(("service", s.path.clone(), format!("{} at {} answers without a login", s.name, s.path)));
        }
    }

    // A socket can be found as a mount and as a Docker API; one thing that breaks two rules is told twice.
    let mut seen = BTreeSet::new();
    found.retain(|(rule, id, _)| seen.insert((*rule, id.clone())));
    let used: BTreeSet<&String> = found.iter().map(|(_, id, _)| id).collect();
    for a in allow.iter().filter(|a| !used.contains(a)) {
        notes.push(format!("--allow {a} matched nothing"));
    }
    let findings = found.into_iter().map(|(rule, id, message)| Finding { rule, allowed: allow.contains(&id), id, message }).collect();
    Ok(Report { findings, notes })
}

/// A name that says its value is, or leads to, a secret.
fn sounds_secret(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    if name.rsplit('_').next() == Some("PASS") {
        return true;
    }
    ["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "CREDENTIAL"].iter().any(|w| name.contains(w))
        || name.split('_').any(|w| w == "TOKEN" || w == "TOKENS")
        || ["TOKEN", "_PWD", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "ENCRYPTION_KEY", "MASTER_KEY", "SIGNING_KEY"].iter().any(|k| name.ends_with(k))
}

/// How the tokens of well-known services begin, whatever the variable is called.
const TOKENS: &[&str] = &[
    "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "glsa_", "xoxb-", "xoxp-", "xapp-",
    "AIza", "SG.", "npm_", "pypi-AgE", "hf_", "dop_v1_", "dckr_pat_", "hvs.", "shpat_",
];
/// Addresses that let whoever has them post: the address is the secret.
const WEBHOOKS: &[&str] = &["hooks.slack.com/services/", "hooks.slack.com/workflows/", "hooks.slack.com/triggers/", "webhook.office.com/webhookb2/"];
const DISCORD: &[&str] = &["discord.com/api/", "discordapp.com/api/"];

fn is_token(text: &str) -> bool {
    text.len() >= 20
        && TOKENS.iter().any(|t| text.starts_with(t))
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && text.bytes().any(|b| b.is_ascii_digit())
}

/// Whether a value is a secret by its own shape.
fn is_secret(value: &str) -> bool {
    let after = |start: &str| value.split_once(start).filter(|(before, _)| before.contains("://")).map(|(_, rest)| rest);
    // `Bearer sk-...`, a list of tokens, or one in quotes.
    value.split([',', ' ', '"', '\'']).any(is_token)
        || value.contains("-----BEGIN ") && value.contains("PRIVATE KEY")
        || WEBHOOKS.iter().any(|w| after(w).is_some_and(|rest| !rest.is_empty()))
        || DISCORD.iter().any(|d| after(d).and_then(|rest| rest.split_once("webhooks/")).is_some_and(|(_, rest)| !rest.is_empty()))
}

/// What a `*_SIGNING_KEY` can hold in place of the key, a public name for it: the fingerprint or number of a PGP key, or a cloud key's address.
fn names_a_key(value: &str) -> bool {
    [16, 40].contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) || value.starts_with("alias/")
}

/// Whether a `*_KEY` holds what looks random: `DATABASE_KEY=9f8e...`, not `CACHE_KEY=orders`.
fn random_key(name: &str, value: &str) -> bool {
    // Laravel and Mailgun put a word before theirs.
    let value = ["base64:", "key-"].iter().find_map(|start| value.strip_prefix(start)).unwrap_or(value);
    let words: Vec<&str> = name.split('_').collect();
    words.len() > 1
        && words.last() == Some(&"KEY")
        && !words.iter().any(|w| ["PUBLIC", "PUB", "GPG", "PGP", "CACHE", "SORT", "PRIMARY", "FOREIGN", "PARTITION", "SITE", "SEARCH", "SENTRY", "PUSHER", "PUBLISHABLE", "KMS"].contains(w))
        && value.len() >= 12
        // `buildlinux64` is a word and a number; what is random goes to and fro.
        && (value.len() >= 20 || value.as_bytes().windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count() > 2)
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && (value.trim_end_matches('=').bytes().all(|b| b.is_ascii_alphanumeric()) || base64(value) || uuid(value))
}

/// Base64 with some of its marks, `+/` or `-_`: long, of mixed case and with few marks, unlike
/// `releases/2026/build12` or `build-2026-12-30`.
fn base64(value: &str) -> bool {
    let marks = value.trim_end_matches('=').bytes().filter(|b| !b.is_ascii_alphanumeric()).collect::<Vec<_>>();
    value.len() >= 32
        && marks.len() <= value.len() / 8
        && marks.iter().all(|b| b"+/-_".contains(b))
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_lowercase())
}

fn uuid(value: &str) -> bool {
    value.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// `clientSecret` and `client-secret` as `client_Secret` and `client_secret`, the way variables are written.
fn words(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && out.ends_with(|p: char| p.is_ascii_lowercase()) {
            out.push('_');
        }
        out.push(if c == '-' { '_' } else { c });
    }
    out
}

/// The name to judge a JSON value by: only one whose last word says that the value itself is a
/// secret. `secretName`, `token_endpoint_auth_method` and `accessTokenLifetime` tell about one.
fn json_name(name: &str) -> String {
    let name = words(name).to_ascii_uppercase();
    let last = name.rsplit('_').next().unwrap_or_default();
    // `DBPassword` and `clientsecret` are one word.
    let itself = ["PASS", "PWD", "KEY"].contains(&last) || ["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "CREDENTIAL", "CREDENTIALS", "APIKEY"].iter().any(|w| last.ends_with(w));
    if itself { name } else { String::new() }
}

/// Whether JSON holds a secret under any of its names.
fn json_secret(value: &Value) -> bool {
    match value {
        // A connection string can be a name, as in `{"redis://:x@cache":{}}`.
        Value::Obj(o) => o.iter().any(|(name, v)| holds_secret("", name) || match v {
            // What Firebase gives every browser.
            Value::Str(s) if name == "apiKey" && s.starts_with("AIza") && o.contains_key("projectId") => false,
            Value::Str(s) => holds_secret(&json_name(name), s),
            // A password can be a number; what else is one counts something.
            Value::Num(n) => ["PASSWORD", "PASSWD", "PASS", "PWD"].iter().any(|w| json_name(name).ends_with(w)) && !n.is_empty(),
            // Docker keeps `user:password` in base64 under each registry.
            Value::Obj(hosts) if name == "auths" => {
                hosts.values().any(|h| matches!(h, Value::Obj(h) if matches!(h.get("auth"), Some(Value::Str(a)) if !a.is_empty())) || json_secret(h))
            }
            Value::Arr(a) if ["PASSWORDS", "SECRETS", "API_KEYS", "APIKEYS"].contains(&words(name).to_ascii_uppercase().as_str()) => {
                a.iter().any(|v| matches!(v, Value::Str(s) if holds_secret("PASSWORD", s)) || json_secret(v))
            }
            other => json_secret(other),
        }),
        Value::Arr(a) => a.iter().any(|v| match v {
            Value::Str(s) => holds_secret("", s),
            other => json_secret(other),
        }),
        Value::Opaque(raw) => is_secret(raw),
        _ => false,
    }
}

/// Whether a variable holds a secret, judged by its name and the shape of its value.
/// `TOKEN_LIMIT=4096`, `REQUIRE_PASSWORD=true` and `DB_PASSWORD_FILE=/run/secrets/db` do not.
pub fn holds_secret(name: &str, value: &str) -> bool {
    let value = value.trim();
    // A pod is called what its owner likes, `sk-server-7d9f8b6c5d` too.
    // JSON is judged by its names and values, not as one text.
    let json = if value.starts_with(['{', '[']) { json::parse(value) } else { None };
    let shape = match &json {
        Some(json) => json_secret(json),
        None => !matches!(name, "HOSTNAME" | "POD_NAME") && is_secret(value),
    };
    if shape {
        return true;
    }
    let text = if json.is_some() { "" } else { value };
    // Connection strings: `user:password@tcp(db:3306)/app`, `host=db password=...`,
    // `jdbc:sqlserver://db;password=...`, `cache:6380,password=...`, `AccountName=a;AccountKey=...`.
    let url = text.contains("://");
    let before_host = ["@tcp(", "@unix(", "@("].iter().find_map(|at| text.split_once(at)).map(|(login, _)| login);
    let in_string = before_host.and_then(|l| l.split_once(':')).is_some_and(|(_, p)| !p.is_empty())
        || 
            // Twice, as a password can begin with a comma or a `#`.
            text.split([' ', ';', '?', '&']).chain(text.split([' ', ';', ',', '?', '&', '#'])).filter_map(|p| p.split_once('=')).any(|(k, v)| {
            let k = k.trim().to_ascii_lowercase();
            let in_url = url && !v.starts_with(['{', '$', '<']) && matches!(k.as_str(), "token" | "access_token" | "auth_token" | "authtoken" | "api-key" | "x-amz-signature" | "api_key" | "apikey" | "secret" | "client_secret" | "sig");
            (in_url || matches!(k.as_str(), "password" | "pwd" | "accesskey" | "accountkey" | "sharedaccesskey" | "sharedaccesssignature")) && !v.is_empty()
        });
    if in_string {
        return true;
    }
    if let Some((_, rest)) = text.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // A token can stand where the user's name does: `https://ghp_...@github.com`, `https://TOKEN:@host`.
        return authority.rsplit_once('@').is_some_and(|(login, _)| match login.split_once(':') {
            Some((user, "")) => user.len() >= 16,
            Some(_) => true,
            None => is_token(login),
        });
    }
    let name = name.to_ascii_uppercase();
    let last = name.rsplit('_').next().unwrap_or_default();
    // An address, as nginx's `proxy_pass` takes.
    // A name that says secret in its other words, such as JWT_SECRET_SIGNING_KEY, is taken at its word.
    let only = |ending: &str| name.strip_suffix(ending).is_some_and(|rest| !sounds_secret(rest.trim_end_matches('_')));
    let address = only("PROXY_PASS") && value.contains(':');
    let arn = value.starts_with("arn:aws") && value.matches(':').count() >= 5;
    if address || arn || only("SIGNING_KEY") && names_a_key(value) {
        return false;
    }
    let limit = value.parse::<f64>().is_ok() && ["LIMIT", "MAX", "MIN", "COUNT", "LENGTH", "SIZE", "TTL", "TIMEOUT", "EXPIRY", "EXPIRES", "WARN", "TOKENS", "AGE", "DAYS", "SECONDS"].contains(&last);
    // A secret can begin with a slash, so only a path that is there, or a name that says so, is one.
    let path = ["FILE", "PATH", "DIR"].contains(&last) || value.starts_with('/') && Path::new(value).exists();
    let switch = matches!(value.to_ascii_lowercase().as_str(), "" | "true" | "false" | "yes" | "no" | "on" | "off" | "none" | "null");
    (sounds_secret(&name) || random_key(&name, value)) && !limit && !path && !switch
}

/// Runs in a container, judged by its root file system or the marks container runtimes leave.
fn in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
        || mounts().iter().any(|m| m.at == "/" && m.kind == "overlay")
}

pub(crate) struct Mount {
    /// The folder of its file system that is mounted.
    source: String,
    pub(crate) at: String,
    kind: String,
    writable: bool,
    pub(crate) noexec: bool,
    /// Kept in memory, with a limit on its size.
    sized: bool,
}

/// /proc/self/mountinfo; empty where there is none (macOS).
pub(crate) fn mounts() -> Vec<Mount> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let plain = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let f: Vec<&str> = left.split(' ').collect();
            let options: Vec<&str> = f.get(5)?.split(',').collect();
            Some(Mount {
                source: plain(f.get(3)?),
                at: plain(f.get(4)?),
                kind: right.split(' ').next()?.to_string(),
                writable: options.contains(&"rw"),
                noexec: options.contains(&"noexec"),
                sized: right.split(' ').nth(2).is_some_and(|o| o.split(',').any(|o| o.starts_with("size="))),
            })
        })
        .collect()
}

/// Files a container runtime mounts into every container.
const RUNTIME_FILES: &[&str] = &["/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/dev/termination-log", "/run/.containerenv"];
/// Views of the kernel, not storage.
const KERNEL: &[&str] = &["proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "devtmpfs", "securityfs", "debugfs", "tracefs", "bpf"];
/// How many names in one mounted folder are looked at.
const NAMES: usize = 500_000;
const SECRET_FOLDERS: &[&str] = &["/run/secrets", "/var/run/secrets", "/etc/secrets"];

/// The process number, as this container counts, of who listens at the other end of `stream`. Zero
/// where that is a process outside it; none where the system does not say.
#[cfg(target_os = "linux")]
fn listener(stream: &std::os::unix::net::UnixStream) -> Option<i32> {
    use std::os::fd::AsRawFd;
    /// `struct ucred`.
    #[repr(C)]
    #[derive(Default)]
    struct Peer {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    unsafe extern "C" {
        fn getsockopt(socket: i32, level: i32, name: i32, value: *mut Peer, size: *mut u32) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = if cfg!(any(target_arch = "powerpc", target_arch = "powerpc64")) { 21 } else { 17 };
    let mut peer = Peer::default();
    let mut size = size_of::<Peer>() as u32;
    // SAFETY: `peer` is as large as `size` says and outlives the call, and the socket is open.
    let told = unsafe { getsockopt(stream.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, &mut peer, &mut size) } == 0;
    (told && size as usize == size_of::<Peer>()).then_some(peer.pid)
}

#[cfg(not(target_os = "linux"))]
fn listener(_stream: &std::os::unix::net::UnixStream) -> Option<i32> {
    None
}

/// Whether something accepts a connection on the socket at `path`. Nothing is sent. With `own_too`
/// false, one that a process of this container listens on is left alone. Whether it was reported.
fn socket(path: &Path, own_too: bool, found: &mut Found) -> bool {
    use std::os::unix::fs::FileTypeExt;
    if !std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        return false;
    }
    // Where many wait already, a connection waits too, for as long as the listener lives.
    let (send, answer) = std::sync::mpsc::channel();
    let to = path.to_path_buf();
    std::thread::spawn(move || send.send(std::os::unix::net::UnixStream::connect(to)));
    let shown = path.display();
    let text = match answer.recv_timeout(std::time::Duration::from_secs(1)) {
        Ok(Ok(stream)) if own_too || listener(&stream).is_none_or(|pid| pid == 0) => format!("the host's socket {shown} accepts a connection"),
        Ok(_) => return false,
        Err(_) => format!("the socket {shown} did not answer within a second, and may be the host's"),
    };
    found.push(("control", format!("unix://{shown}"), text));
    true
}

/// Whether a path says that what it leads to is a secret: `/etc/app/db-password`, `/vault/secrets/db`,
/// `/data/server.key`, not `/data/orders.db` or `/data/tokenizer.json`.
fn path_says_secret(path: &Path) -> bool {
    const SAYS: &[&str] = &["password", "passwd", "passphrase", "secret", "credential"];
    const NAMED_KEYS: &[&str] = &["apikey", "privatekey", "accesskey", "encryptionkey", "signingkey", "masterkey", "sessionkey", "jwtkey", "certkey"];
    const WORDS: &[&str] = &["tokens", "accesstokens", "creds", "pass", "dbpass", "pwd", "pw", "kubeconfig", "keytab"];
    const CODE: &[&str] = &["py", "pyc", "pyi", "js", "mjs", "cjs", "ts", "tsx", "jsx", "css", "scss", "html", "map", "svg", "png", "so", "rb", "php", "go", "java", "class", "rs", "h"];
    const KEYS: &[&str] = &["key", "p12", "pfx", "pkcs12", "jks", "bks", "keystore", "kdbx", "ppk"];
    const FILES: &[&str] = &[".netrc", ".pgpass", "pgpass.conf", ".my.cnf", ".npmrc", ".pypirc", ".git-credentials", ".dockercfg", ".s3cfg", ".boto", ".erlang.cookie", "secring.gpg", "private.asc", "service-account.json", "service_account.json"];
    const SSH: &[&str] = &["rsa", "ecdsa", "ed25519", "dsa"];
    const PACKAGES: &[&str] = &["node_modules", "site-packages", "dist-packages"];
    let split = |text: &str| -> Vec<String> { text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(String::from).collect() };
    let text = path.to_string_lossy().to_ascii_lowercase();
    let (folder, file) = text.rsplit_once('/').unwrap_or(("", &text));
    let ends = |any: &[&str]| any.iter().any(|e| text.ends_with(e));
    if folder.split('/').any(|f| f == "secrets" || f == "secret") || ends(&[".kube/config", ".docker/config.json", "age/keys.txt"]) || FILES.contains(&file) {
        return true;
    }
    let words = split(file);
    let has = |any: &[&str]| words.iter().any(|w| any.contains(&w.as_str()));
    // Python's `secrets.pyc`, a model's `special_tokens_map.json`, and the list of users that a
    // container with a user of its own makes.
    let model = has(&["tokens"]) && has(&["special", "added", "design"]);
    if file.rsplit_once('.').is_some_and(|(_, e)| CODE.contains(&e)) || model || text == "/tmp/passwd" {
        return false;
    }
    let says = |folder: &str| {
        let folder = split(folder).concat();
        SAYS.iter().chain(NAMED_KEYS).any(|w| folder.contains(w)) || folder == "token" || WORDS.contains(&folder.as_str())
    };
    if !folder.split('/').any(|f| PACKAGES.contains(&f)) && folder.split('/').any(says) {
        return true;
    }
    let joined = words.concat();
    let stem = split(file.trim_start_matches('.').split('.').next().unwrap_or_default());
    let example = has(&["example", "sample", "template"]);
    // `public.key` and `jwt.pub.key`, not `public-api.key`.
    let open = ends(&[".pub"]) || has(&["truststore"]) || ends(&[".pem"]) && has(&["public", "pub"]) || words.windows(2).any(|w| (w[0] == "public" || w[0] == "pub") && w[1] == "key");
    let key = file.split('.').skip(1).any(|e| KEYS.contains(&e))
        || stem.last().is_some_and(|w| w == "key") && !has(&["cache", "sort", "primary", "foreign", "partition"])
        || SSH.iter().any(|k| file.starts_with(&format!("id_{k}")) || file.ends_with(&format!("_{k}")))
        || file.ends_with(".pem") && !file.contains("cert") && !file.contains("root") && !has(&["ca", "chain", "fullchain", "bundle", "dhparam", "dhparams"]);
    SAYS.iter().any(|w| joined.contains(w))
        || has(WORDS)
        || words.iter().any(|w| w.ends_with("token"))
        || !open && (key || NAMED_KEYS.iter().any(|w| joined.contains(w)))
        || !example && (file == ".env" || file.starts_with(".env.") || file.ends_with(".env"))
}

/// What `files` finds.
#[derive(Default)]
struct Inside {
    files: Vec<std::path::PathBuf>,
    sockets: Vec<std::path::PathBuf>,
}

/// How many files or sockets of one folder are told.
const TOLD: usize = 20;

/// Sockets, and readable files that `keep` takes, under `dir`, looking
/// `depth` folders deep and at no more than `left` names. Folders near the top come first.
/// Kubernetes keeps each file twice, once under a name that starts with `..`; that copy is skipped.
fn files(dir: &Path, depth: u8, keep: &dyn Fn(&Path) -> bool, left: &mut usize, out: &mut Inside) {
    use std::os::unix::fs::FileTypeExt;
    let mut folders = std::collections::VecDeque::from([(dir.to_path_buf(), depth)]);
    while let Some((dir, depth)) = folders.pop_front() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if *left == 0 {
                break;
            }
            *left -= 1;
            if entry.file_name().to_string_lossy().starts_with("..") {
                continue;
            }
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            // A link is followed to a file or a socket, not to a folder.
            let Ok(target) = (if kind.is_symlink() { std::fs::metadata(&path).map(|m| m.file_type()) } else { Ok(kind) }) else { continue };
            if target.is_file() && keep(&path) && reach::probe(&path) == Reach::Readable {
                out.files.push(path);
            } else if target.is_socket() {
                out.sockets.push(path);
            } else if kind.is_dir() && depth > 0 {
                folders.push_back((path, depth - 1));
            }
        }
    }
    out.files.sort();
    out.sockets.sort();
}

/// Block devices under `dir`, looking `depth` folders deep. /proc and /sys hold none.
fn block_devices(dir: &Path, depth: u8, out: &mut BTreeSet<std::path::PathBuf>) {
    use std::os::unix::fs::FileTypeExt;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(t) if t.is_block_device() => drop(out.insert(path)),
            Ok(t) if t.is_dir() && depth > 0 && path != Path::new("/proc") && path != Path::new("/sys") => block_devices(&path, depth - 1, out),
            _ => {}
        }
    }
}

/// Disks that this process can read or write past every file system on them. They are in /dev or a
/// folder of it, or, given another name, in the folders at the top.
fn disks(found: &mut Found, allow: &[String]) {
    const MANY: usize = 5;
    let mut devices = BTreeSet::new();
    block_devices(Path::new("/dev"), 3, &mut devices);
    block_devices(Path::new("/"), 2, &mut devices);
    let mut open: Vec<(String, &str)> = devices
        .iter()
        .filter_map(|path| {
            let access = match (reach::probe(path) == Reach::Readable, reach::probe_write(path) == Write::Writable) {
                (true, true) => "read and written",
                (true, false) => "read",
                (false, true) => "written",
                (false, false) => return None,
            };
            Some((path.display().to_string(), access))
        })
        .collect();
    // Told as one where there are many, and where that is how they were accepted, so that the answer
    // does not change with the number of disks.
    let one_by_one = open.iter().any(|(path, _)| allow.contains(path));
    let as_one = !open.is_empty() && allow.iter().any(|a| a == "disks");
    if as_one || open.len() > MANY && !one_by_one {
        open.sort_by_key(|(path, _)| ["loop", "ram", "nbd", "zram"].iter().any(|k| path.contains(k)));
        found.push(("control", "disks".into(), format!("{} disk(s) can be read or written, with every file on them, such as {}", open.len(), open[0].0)));
    } else {
        found.extend(open.into_iter().map(|(path, access)| ("control", path.clone(), format!("the disk {path} can be {access}, with every file on it"))));
    }
}

/// The last container number, 64 hexadecimal digits, in a list of control groups.
fn container_number(groups: &str) -> Option<&str> {
    groups.split(|c: char| !c.is_ascii_alphanumeric()).rfind(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether processes outside this container are in its /proc, as with `--pid host`. The host's
/// process namespace has a number of its own; a control group outside this container's shows as a
/// path that leads up; and where the host's control groups are shown, it lacks this container's
/// number. All can be read whoever runs the process. One that has ended may have lost its groups.
fn sees_other_processes() -> bool {
    const HOST: &str = "pid:[4026531836]";
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = container_number(&own);
    let outside = |p: std::fs::DirEntry| {
        let groups = std::fs::read_to_string(p.path().join("cgroup")).unwrap_or_default();
        let ended = || std::fs::read_to_string(p.path().join("stat")).is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, state)| state.starts_with(['Z', 'X'])));
        let up = groups.lines().any(|l| l.splitn(3, ':').nth(2).is_some_and(|g| g.starts_with("/..")));
        p.file_name().to_string_lossy().parse::<u32>().is_ok() && (up || !groups.is_empty() && own.is_some_and(|n| !groups.contains(n)) && !ended())
    };
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|l| l.as_os_str() == HOST) || std::fs::read_dir("/proc").into_iter().flatten().flatten().any(outside)
}

/// What a container runtime itself puts under /dev: the folder, its memory for sharing, the console
/// and single devices. Kubernetes can put an empty folder of the pod's own at /dev/shm. A runtime
/// gives that memory a size; the host's own has none, unless its administrator set one.
fn runtime_device(m: &Mount) -> bool {
    use std::os::unix::fs::FileTypeExt;
    const HOST: &str = "ipc:[4026531839]";
    let own_memory = || m.kind == "tmpfs" && m.source == "/" && m.sized && !std::fs::read_link("/proc/self/ns/ipc").is_ok_and(|l| l.as_os_str() == HOST);
    let shared = m.at == "/dev/shm" && (own_memory() || m.source.contains("/kubernetes.io~empty-dir/"));
    let device = || std::fs::metadata(&m.at).is_ok_and(|t| t.file_type().is_char_device() || t.file_type().is_block_device());
    let pages = m.kind == "hugetlbfs" && m.source == "/" && m.at.starts_with("/dev/");
    m.at == "/dev" || shared || pages || m.at.starts_with("/dev/") && device()
}

/// Linux: what the kernel says this process may do, and what was mounted into the container.
fn platform(found: &mut Found, notes: &mut Vec<String>, allow: &[String], public: bool) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| u64::from_str_radix(v.trim_start_matches(':').trim(), 16).ok());
    let effective = field("CapEff");
    match effective {
        // CAP_SYS_ADMIN is bit 21. A container's root does not have it unless it was given.
        Some(caps) if caps >> 21 & 1 == 1 => found.push((
            "control",
            "admin".into(),
            "this process has administrator rights (CAP_SYS_ADMIN): root on a server, or a privileged container".into(),
        )),
        Some(_) => {}
        None => notes.push("administrator rights were not judged: this system has no /proc/self/status".into()),
    }
    // On a server an administrator has every disk, and that is told already. In a container the
    // right does not bring the disks with it.
    if effective.is_some_and(|caps| caps >> 21 & 1 == 0) || in_container() {
        disks(found, allow);
    }
    if public {
        // What Docker gives a container's root. Anything more, such as CAP_NET_ADMIN, can undo what
        // is checked here. In a container a set-user-ID program can also gain what is only allowed.
        const USUAL: u64 = 0xa804_25fb;
        let gain = if in_container() && field("NoNewPrivs") != Some(1) { field("CapBnd").unwrap_or(0) } else { 0 };
        let more = (effective.unwrap_or(0) | gain) & !USUAL;
        if more != 0 {
            let named = [(12, "CAP_NET_ADMIN"), (16, "CAP_SYS_MODULE"), (19, "CAP_SYS_PTRACE"), (21, "CAP_SYS_ADMIN")];
            let names: Vec<&str> = named.iter().filter(|(bit, _)| more >> bit & 1 == 1).map(|(_, n)| *n).collect();
            let names = if names.is_empty() { format!("mask {more:x}") } else { names.join(", ") };
            found.push(("control", "capabilities".into(), format!("this process has, or could gain, rights beyond a container's usual ones ({names})")));
        }
    }
    let secret = |path: &Path, found: &mut Found| {
        let path = path.display().to_string();
        found.push(("secret", path.clone(), format!("mounted secret {path} can be read")));
    };
    // Kubernetes puts its public certificate and the namespace's name beside the token.
    let private = |path: &Path| !path.file_name().is_some_and(|n| n == "ca.crt" || n == "namespace");
    // What is not listed is a finding too: accepting the listed ones does not accept the rest.
    let secrets = |at: &str, inside: &Inside, found: &mut Found| {
        inside.files.iter().take(TOLD).for_each(|p| secret(p, found));
        if inside.files.len() > TOLD {
            found.push(("secret", at.into(), format!("{at} holds more than {TOLD} secrets that can be read; {TOLD} of them are listed")));
        }
    };
    for dir in SECRET_FOLDERS {
        // /var/run is often a link to /run.
        if *dir != "/var/run/secrets" || !Path::new("/var/run").is_symlink() {
            let mut under = Inside::default();
            files(Path::new(dir), 5, &private, &mut { NAMES }, &mut under);
            secrets(dir, &under, found);
        }
    }
    if !in_container() {
        notes.push("not in a container: folders are not judged; name the ones that are off limits with --deny /PATH".into());
        return;
    }
    let others = sees_other_processes();
    if others {
        found.push(("control", "processes".into(), "processes outside this container can be seen, and those of the same user read: their variables and files".into()));
    }
    for m in mounts() {
        let at = Path::new(&m.at);
        let runtime = m.at == "/" || RUNTIME_FILES.contains(&m.at.as_str()) || KERNEL.contains(&m.kind.as_str()) || runtime_device(&m);
        if runtime || ["/proc", "/sys"].iter().chain(SECRET_FOLDERS).any(|p| at.starts_with(p)) {
            continue;
        }
        // A whole file system in memory is a Kubernetes secret, which is mounted read-only, or scratch
        // space, where a service keeps its own data and only a name can tell a secret.
        let memory = m.kind == "tmpfs" && m.source == "/" && m.at != "/dev/shm";
        let (mut inside, mut left) = (Inside::default(), NAMES);
        files(at, 3, &|p| memory && private(p) && (!m.writable || path_says_secret(p)), &mut left, &mut inside);
        if left == 0 {
            notes.push(format!("{} holds many files; only {NAMES} names in it were looked at", m.at));
        }
        // Where processes from outside are visible, a number does not tell whose the listener is.
        // What gives control of the host is told first.
        inside.sockets.push(at.to_path_buf());
        inside.sockets.sort_by_key(|p| !["docker.sock", "podman.sock", "containerd.sock", "crio.sock"].iter().any(|s| p.ends_with(s)));
        let mut told = 0;
        for path in &inside.sockets {
            if told == TOLD {
                found.push(("control", format!("unix://{}/", m.at), format!("{} may hold more sockets of the host than the {TOLD} that are listed", m.at)));
                break;
            }
            told += usize::from(socket(path, others, found));
        }
        if memory {
            secrets(&m.at, &inside, found);
            // The system does not say whose it is.
            if m.writable {
                notes.push(format!("{} is kept in memory and can be read and written; if it is shared with the host or another container, name it with --deny {}", m.at, m.at));
            }
            continue;
        }
        let access = if m.writable { "read and written" } else { "read" };
        // Docker and Podman keep a named volume at .../volumes/NAME/_data. Anything else is a
        // folder of the host.
        let volume = m.source.strip_suffix("/_data").and_then(|v| v.rsplit_once("/volumes/")).is_some_and(|(store, name)| !name.contains('/') && ["/docker", "/containers/storage"].iter().any(|s| store.ends_with(s)));
        if volume && !public {
            notes.push(format!("volume at {} can be {access}; if it holds more than this service's own data, name it with --deny {}", m.at, m.at));
        } else if !matches!(reach::probe(at), Reach::Absent | Reach::DeniedPermissions | Reach::DeniedPrivacy | Reach::Error(_)) {
            let kind = match volume {
                true => "is a volume",
                false if m.at == "/dev/shm" && m.kind == "tmpfs" => "seems to be the host's own, as it is shared or has no size limit,",
                false => "comes from the host",
            };
            found.push(("mount", m.at.clone(), format!("{} {kind} and can be {access}", m.at)));
        }
    }
}

/// The default gateway from /proc/net/route: in a container on a bridge, its host.
fn gateway() -> Option<IpAddr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let gateway = u32::from_str_radix(f.get(2)?, 16).ok()?;
        (*f.get(1)? == "00000000" && gateway != 0).then(|| IpAddr::from(gateway.to_ne_bytes()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_says_secret_or_does_not() {
        for path in ["/etc/app/db-password", "/vault/secrets/db", "/data/server.key", "/x/ca-key.pem", "/x/replica-key.pem", "/x/server-cert-key.pem", "/x/privkey.pem", "/x/replica.pem", "/d/primary.key", "/d/cache-server.key", "/d/db-primary.pem", "/d/api-key/current", "/d/private_key/current", "/d/kubeconfig/current", "/d/creds/current", "/d/pass/current", "/d/passwords/current", "/d/token/current", "/x/creds.json", "/x/githubtoken", "/x/key", "/x/public-api.key", "/x/server-certkey.pem", "/x/accessToken", "/x/encryptionKey", "/x/service_account.json", "/x/public_api_token", "/x/postgres_pw", "/x/id_ed25519_sk", "/x/deploy_rsa", "/x/.env.production", "/x/prod.env", "/x/.kube/config", "/x/.docker/config.json", "/x/sa-key.json", "/x/.azure/accessTokens.json", "/x/.my.cnf", "/x/krb5.keytab", "/x/sops/age/keys.txt", "/x/signing_key", "/x/server.key.bak", "/x/db_pwd", "/vault/secrets/app.js", "/x/.env", "/x/api_token", "/root/.ssh/id_ed25519"] {
            assert!(path_says_secret(Path::new(path)), "{path}");
        }
        for path in ["/data/orders.db", "/data/tokenizer.json", "/x/ca.pem", "/x/ca-cert.pem", "/x/fullchain.pem", "/x/cert.pem", "/data/keys.db", "/d/signing-key.pub", "/d/jwt-key.pub", "/d/public-signing-key.pem", "/app/node_modules/js-tokens/index.js", "/app/node_modules/js-tokens/README.md", "/app/node_modules/password-prompt/README.md", "/app/tokens/x.py", "/x/cache-key", "/x/sort_key.json", "/x/public_key.pem", "/m/special_tokens_map.json", "/m/added_tokens.json", "/tmp/passwd", "/x/secrets.cpython-312.pyc", "/x/tokens.css", "/x/truststore.jks", "/x/dhparam.pem", "/x/isrgrootx1.pem", "/x/global-bundle.pem", "/x/public.key", "/x/jwt.pub.key", "/x/.env.example", "/data/compass", "/x/id_ed25519.pub"] {
            assert!(!path_says_secret(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn a_container_number_is_read_from_control_groups() {
        let id = "0123456789abcdef".repeat(4);
        assert_eq!(container_number(&format!("0::/system.slice/docker-{id}.scope/init")), Some(id.as_str()));
        assert_eq!(container_number("0::/"), None);
    }
}
