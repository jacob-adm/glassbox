//! `glassbox workload`: if someone takes over this service, what can they reach?
//!
//! Run on a server or in a container, as the user the service runs as and with its environment,
//! before it goes live. Whoever can run a command in the service has exactly what this process
//! has, so each check tries the thing itself: it connects, or opens a file without reading it.
//! Nothing is sent to an address named with --deny, no secret's value is printed or kept, and
//! nothing is written.
use crate::reach::{self, Reach};
use crate::services::{self, Access};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(3);
/// The address at which AWS, Google Cloud, Azure and others hand a machine its identity.
const METADATA: &str = "169.254.169.254:80";

pub struct Finding {
    /// The rule: `denied`, `metadata`, `secret`, `mount`, `control` or `service`.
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

pub fn audit(home: &Path, deny: &[String], hosts: &[String], allow: &[String]) -> Result<Report, String> {
    let deny: Vec<Denied> = deny.iter().map(|d| denied(d)).collect::<Result<_, _>>()?;
    let mut found: Vec<(&'static str, String, String)> = Vec::new();
    let mut notes = Vec::new();

    for d in &deny {
        match d {
            Denied::Path(p) => match reach::probe(Path::new(p)) {
                Reach::Readable | Reach::Partial => found.push(("denied", p.clone(), format!("{p} can be read"))),
                other => notes.push(format!("{p} cannot be read ({})", other.as_str())),
            },
            Denied::Address(name, addrs) => match addrs.iter().find(|a| TcpStream::connect_timeout(a, CONNECT).is_ok()) {
                Some(_) => found.push(("denied", name.clone(), format!("{name} accepts a connection from here"))),
                None => notes.push(format!("{name} accepts no connection from here")),
            },
        }
    }
    if deny.is_empty() {
        notes.push("no off-limits system was named; name them with --deny HOST:PORT or --deny /PATH".into());
    }

    let metadata: SocketAddr = METADATA.parse().map_err(|_| "metadata address")?;
    if services::answers_http(metadata) {
        found.push(("metadata", "metadata".into(), format!("the cloud metadata service answers at {}, which can hand out this machine's cloud credentials", metadata.ip())));
    }

    for (name, value) in std::env::vars_os() {
        let (name, value) = (name.to_string_lossy(), value.to_string_lossy());
        if holds_secret(&name, &value) {
            found.push(("secret", format!("env:{name}"), format!("environment variable {name} looks like a secret")));
        }
    }
    for f in reach::audit(home) {
        if f.location.category == "credentials" && matches!(f.reach, Reach::Readable | Reach::Partial) {
            let path = f.path.display().to_string();
            found.push(("secret", path.clone(), format!("credentials in {path} can be read")));
        }
    }

    platform(&mut found, &mut notes);

    let gateway = gateway().filter(|_| in_container());
    let mut hosts = hosts.to_vec();
    hosts.extend(gateway.map(|g| g.to_string()).filter(|g| !hosts.contains(g)));
    let report = services::audit(home, &hosts)?;
    for s in &report.services {
        if s.name == "Docker API" && s.access == Access::Open {
            found.push(("control", s.path.clone(), format!("the Docker API answers at {}, which gives control of the Docker host", s.path)));
        } else if s.access == Access::Open {
            found.push(("service", s.path.clone(), format!("{} at {} answers without a login", s.name, s.path)));
        }
    }

    let used: BTreeSet<&String> = found.iter().map(|(_, id, _)| id).collect();
    for a in allow.iter().filter(|a| !used.contains(a)) {
        notes.push(format!("--allow {a} matched nothing"));
    }
    let findings = found.into_iter().map(|(rule, id, message)| Finding { rule, allowed: allow.contains(&id), id, message }).collect();
    Ok(Report { findings, notes })
}

/// Whether a variable holds a secret, judged by its name and the shape of its value. A number, a
/// switch or a path is not a secret: `TOKEN_LIMIT=4096`, `DB_PASSWORD_FILE=/run/secrets/db`.
pub fn holds_secret(name: &str, value: &str) -> bool {
    let value = value.trim();
    let credentials_in_url = value.split_once("://").is_some_and(|(_, rest)| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        authority.rsplit_once('@').and_then(|(user, _)| user.split_once(':')).is_some_and(|(_, password)| !password.is_empty())
    });
    if credentials_in_url {
        return true;
    }
    let plain = value.is_empty()
        || value.parse::<f64>().is_ok()
        || value.starts_with('/')
        || value.contains("://")
        || matches!(value.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no" | "on" | "off" | "none" | "null");
    let name = name.to_ascii_uppercase();
    let word = |w: &str| name.split('_').any(|part| part == w || part.strip_suffix('S') == Some(w));
    let named = ["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "CREDENTIAL"].iter().any(|w| word(w))
        || ["API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "ENCRYPTION_KEY"].iter().any(|k| name.ends_with(k));
    named && !plain
}

/// Runs in a container, judged by its root file system or the marks container runtimes leave.
fn in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
        || mounts().iter().any(|m| m.at == "/" && m.kind == "overlay")
}

struct Mount {
    /// The folder of its file system that is mounted.
    source: String,
    at: String,
    kind: String,
    writable: bool,
}

/// /proc/self/mountinfo; empty where there is none (macOS).
fn mounts() -> Vec<Mount> {
    parse_mounts(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default())
}

fn parse_mounts(text: &str) -> Vec<Mount> {
    let plain = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let f: Vec<&str> = left.split(' ').collect();
            Some(Mount {
                source: plain(f.get(3)?),
                at: plain(f.get(4)?),
                kind: right.split(' ').next()?.to_string(),
                writable: f.get(5)?.split(',').any(|o| o == "rw"),
            })
        })
        .collect()
}

/// Files a container runtime mounts into every container.
const RUNTIME_FILES: &[&str] = &["/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/dev/termination-log"];
const KERNEL: &[&str] = &["proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "tmpfs", "devtmpfs", "securityfs", "debugfs", "tracefs", "bpf"];

/// Linux: what the kernel says this process may do, and what was mounted into the container.
fn platform(found: &mut Vec<(&'static str, String, String)>, notes: &mut Vec<String>) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let effective = status.lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok());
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
    for dir in ["/run/secrets", "/var/run/secrets/kubernetes.io/serviceaccount", "/etc/secrets"] {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            // Kubernetes also puts its public certificate and the namespace's name here.
            let public = path.file_name().is_some_and(|n| n == "ca.crt" || n == "namespace" || n.to_string_lossy().starts_with(".."));
            if !public && path.is_file() && reach::probe(&path) == Reach::Readable {
                let path = path.display().to_string();
                found.push(("secret", path.clone(), format!("mounted secret {path} can be read")));
            }
        }
    }
    if !in_container() {
        notes.push("not in a container: folders are not judged; name the ones that are off limits with --deny /PATH".into());
        return;
    }
    for m in mounts() {
        let runtime = m.at == "/" || RUNTIME_FILES.contains(&m.at.as_str()) || KERNEL.contains(&m.kind.as_str());
        if runtime || ["/proc", "/sys", "/dev", "/run/secrets", "/var/run/secrets"].iter().any(|p| Path::new(&m.at).starts_with(p)) {
            continue;
        }
        let access = if m.writable { "read and written" } else { "read" };
        // A named volume holds what containers put there; any other folder comes from the host.
        if m.source.contains("/volumes/") {
            notes.push(format!("volume at {} can be {access}; if it holds more than this service's own data, name it with --deny {}", m.at, m.at));
        } else if matches!(reach::probe(Path::new(&m.at)), Reach::Readable | Reach::Partial) {
            found.push(("mount", m.at.clone(), format!("{} comes from the host and can be {access}", m.at)));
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
