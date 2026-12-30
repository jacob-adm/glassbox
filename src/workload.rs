//! `glassbox workload`: if someone takes over this service, what can they reach?
//!
//! Run on a server or in a container, as the user the service runs as and with its environment,
//! before it goes live. Whoever can run a command in the service has exactly what this process
//! has, so each check tries the thing itself: it connects, or opens a file without reading it.
//! Nothing is sent to an address named with --deny, no secret's value is printed or kept, and
//! nothing is written.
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

pub fn audit(home: &Path, deny: &[String], hosts: &[String], allow: &[String], public: bool) -> Result<Report, String> {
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

    platform(&mut found, &mut notes, public);
    for path in RUNTIME_SOCKETS {
        socket(Path::new(path), &mut found);
    }
    if public {
        crate::public::audit(home, &mut found, &mut notes)?;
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
    "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xapp-",
    "AIza", "SG.", "npm_", "pypi-", "hf_", "dop_v1_",
];
/// Addresses that let whoever has them post: the address is the secret.
const WEBHOOKS: &[&str] = &["hooks.slack.com/services/", "discord.com/api/webhooks/", "discordapp.com/api/webhooks/", "webhook.office.com/webhookb2/"];

/// Whether a value is a secret by its own shape.
fn is_secret(value: &str) -> bool {
    let token = value.len() >= 20 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && value.bytes().any(|b| b.is_ascii_digit());
    token && TOKENS.iter().any(|t| value.starts_with(t))
        || value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----")
        || WEBHOOKS.iter().any(|w| value.split_once(w).is_some_and(|(before, rest)| before.contains("://") && !rest.is_empty()))
}

/// Whether a `*_KEY` holds what looks random: `DATABASE_KEY=9f8e...`, not `CACHE_KEY=orders`.
fn random_key(name: &str, value: &str) -> bool {
    let words: Vec<&str> = name.split('_').collect();
    words.len() > 1
        && words.last() == Some(&"KEY")
        && !words.iter().any(|w| ["PUBLIC", "PUB", "GPG", "PGP", "CACHE", "SORT", "PRIMARY", "FOREIGN", "PARTITION"].contains(w))
        && value.len() >= 12
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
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

/// Whether JSON holds a secret under any of its names.
fn json_secret(value: &Value) -> bool {
    match value {
        Value::Obj(o) => o.iter().any(|(name, v)| match v {
            Value::Str(s) => holds_secret(&words(name), s),
            // A password can be a number.
            Value::Num(n) => holds_secret(&words(name), n),
            other => json_secret(other),
        }),
        Value::Arr(a) => a.iter().any(|v| match v {
            Value::Str(s) => holds_secret("", s),
            other => json_secret(other),
        }),
        _ => false,
    }
}

/// Whether a variable holds a secret, judged by its name and the shape of its value.
/// `TOKEN_LIMIT=4096`, `REQUIRE_PASSWORD=true` and `DB_PASSWORD_FILE=/run/secrets/db` do not.
pub fn holds_secret(name: &str, value: &str) -> bool {
    let value = value.trim();
    if is_secret(value) || value.starts_with(['{', '[']) && json::parse(value).is_some_and(|v| json_secret(&v)) {
        return true;
    }
    // Connection strings: `user:password@tcp(db:3306)/app`, `host=db password=...`,
    // `jdbc:sqlserver://db;password=...`, `cache:6380,password=...`, `AccountName=a;AccountKey=...`.
    let before_host = ["@tcp(", "@unix(", "@("].iter().find_map(|at| value.split_once(at)).map(|(login, _)| login);
    let in_string = before_host.and_then(|l| l.split_once(':')).is_some_and(|(_, p)| !p.is_empty())
        || value.split([' ', ';', ',', '?', '&']).filter_map(|p| p.split_once('=')).any(|(k, v)| {
            let k = k.trim().to_ascii_lowercase();
            let in_url = value.contains("://") && matches!(k.as_str(), "token" | "access_token" | "api_key" | "apikey" | "secret" | "client_secret" | "sig");
            (in_url || matches!(k.as_str(), "password" | "pwd" | "accountkey" | "sharedaccesskey" | "sharedaccesssignature")) && !v.is_empty()
        });
    if in_string {
        return true;
    }
    if let Some((_, rest)) = value.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        return authority.rsplit_once('@').and_then(|(user, _)| user.split_once(':')).is_some_and(|(_, password)| !password.is_empty());
    }
    let name = name.to_ascii_uppercase();
    let last = name.rsplit('_').next().unwrap_or_default();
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
            })
        })
        .collect()
}

/// Files a container runtime mounts into every container.
const RUNTIME_FILES: &[&str] = &["/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/dev/termination-log", "/run/.containerenv"];
/// Views of the kernel, not storage.
const KERNEL: &[&str] = &["proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "devtmpfs", "securityfs", "debugfs", "tracefs", "bpf"];
const SECRET_FOLDERS: &[&str] = &["/run/secrets", "/var/run/secrets", "/etc/secrets"];

/// Whether something accepts a connection on the socket at `path`. Nothing is sent.
fn socket(path: &Path, found: &mut Found) {
    use std::os::unix::fs::FileTypeExt;
    let is_socket = std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket());
    if is_socket && std::os::unix::net::UnixStream::connect(path).is_ok() {
        let id = format!("unix://{}", path.display());
        found.push(("control", id.clone(), format!("the host's socket {} accepts a connection", path.display())));
    }
}

/// Readable files and sockets under `dir`, at most `LIMIT` of them, looking `depth` folders deep.
/// Kubernetes keeps each file twice, once under a name that starts with `..`; that copy is skipped.
fn files(dir: &Path, depth: u8, out: &mut Vec<std::path::PathBuf>) {
    const LIMIT: usize = 20;
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut paths: Vec<_> = entries.flatten().filter(|e| !e.file_name().to_string_lossy().starts_with("..")).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if out.len() >= LIMIT {
            return;
        }
        use std::os::unix::fs::FileTypeExt;
        match std::fs::metadata(&path).map(|m| m.file_type()) {
            Ok(t) if t.is_file() && reach::probe(&path) == Reach::Readable => out.push(path),
            Ok(t) if t.is_socket() => out.push(path),
            Ok(t) if t.is_dir() && depth > 0 && !path.is_symlink() => files(&path, depth - 1, out),
            _ => {}
        }
    }
}

/// Disks that this process can read or write past every file system on them: block devices in /dev,
/// and in the top folder, where one can be given another name.
fn disks(found: &mut Found) {
    use std::os::unix::fs::FileTypeExt;
    for entry in ["/dev", "/"].iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_block_device()) {
            let access = match (reach::probe(&path) == Reach::Readable, reach::probe_write(&path) == Write::Writable) {
                (true, true) => "read and written",
                (true, false) => "read",
                (false, true) => "written",
                (false, false) => continue,
            };
            let path = path.display().to_string();
            found.push(("control", path.clone(), format!("the disk {path} can be {access}, with every file on it")));
        }
    }
}

/// Whether processes outside this container are in its /proc, as with `--pid host`. The host's
/// process namespace has a number of its own; and a control group outside this container's shows as
/// a path that leads up. Both can be read whoever runs the process.
fn sees_other_processes() -> bool {
    const HOST: &str = "pid:[4026531836]";
    let outside = |p: std::fs::DirEntry| {
        let groups = std::fs::read_to_string(p.path().join("cgroup")).unwrap_or_default();
        p.file_name().to_string_lossy().parse::<u32>().is_ok() && groups.lines().any(|l| l.splitn(3, ':').nth(2).is_some_and(|g| g.starts_with("/..")))
    };
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|l| l.as_os_str() == HOST) || std::fs::read_dir("/proc").into_iter().flatten().flatten().any(outside)
}

/// What a container runtime itself puts under /dev: the folder, its memory for sharing, the console
/// and single devices. Kubernetes can put an empty folder of the pod's own at /dev/shm.
fn runtime_device(m: &Mount) -> bool {
    let shared = m.at == "/dev/shm" && (m.kind == "tmpfs" && m.source == "/" || m.source.contains("/kubernetes.io~empty-dir/"));
    let device = || std::fs::metadata(&m.at).is_ok_and(|t| !t.is_dir() && !t.is_file());
    m.at == "/dev" || shared || m.at.starts_with("/dev/") && device()
}

/// Linux: what the kernel says this process may do, and what was mounted into the container.
fn platform(found: &mut Found, notes: &mut Vec<String>, public: bool) {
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
    // An administrator has every disk; that is told already.
    if effective.is_some_and(|caps| caps >> 21 & 1 == 0) {
        disks(found);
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
        // Kubernetes puts its public certificate and the namespace's name beside the token.
        if !path.file_name().is_some_and(|n| n == "ca.crt" || n == "namespace") {
            let path = path.display().to_string();
            found.push(("secret", path.clone(), format!("mounted secret {path} can be read")));
        }
    };
    let mut under = Vec::new();
    for dir in SECRET_FOLDERS {
        // /var/run is often a link to /run.
        if *dir != "/var/run/secrets" || !Path::new("/var/run").is_symlink() {
            files(Path::new(dir), 5, &mut under);
        }
    }
    under.iter().for_each(|p| secret(p, found));
    if !in_container() {
        notes.push("not in a container: folders are not judged; name the ones that are off limits with --deny /PATH".into());
        return;
    }
    if sees_other_processes() {
        found.push(("control", "processes".into(), "processes outside this container can be seen, and those of the same user read: their variables and files".into()));
    }
    for m in mounts() {
        let at = Path::new(&m.at);
        let runtime = m.at == "/" || RUNTIME_FILES.contains(&m.at.as_str()) || KERNEL.contains(&m.kind.as_str()) || runtime_device(&m);
        if runtime || ["/proc", "/sys"].iter().chain(SECRET_FOLDERS).any(|p| at.starts_with(p)) {
            continue;
        }
        let mut inside = Vec::new();
        files(at, 3, &mut inside);
        inside.iter().chain([&at.to_path_buf()]).for_each(|p| socket(p, found));
        // A whole file system in memory is a Kubernetes secret, or scratch space that starts empty.
        if m.kind == "tmpfs" && m.source == "/" {
            inside.iter().filter(|p| p.is_file()).for_each(|p| secret(p, found));
            continue;
        }
        let access = if m.writable { "read and written" } else { "read" };
        // Docker and Podman keep a named volume at .../volumes/NAME/_data. Anything else is a
        // folder of the host.
        let volume = m.source.strip_suffix("/_data").and_then(|v| v.rsplit_once("/volumes/")).is_some_and(|(store, name)| !name.contains('/') && ["/docker", "/containers/storage"].iter().any(|s| store.ends_with(s)));
        if volume && !public {
            notes.push(format!("volume at {} can be {access}; if it holds more than this service's own data, name it with --deny {}", m.at, m.at));
        } else if !matches!(reach::probe(at), Reach::Absent | Reach::DeniedPermissions | Reach::DeniedPrivacy | Reach::Error(_)) {
            let kind = if volume { "is a volume" } else { "comes from the host" };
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
