//! `workload --public`: a service that strangers can log in to, such as a demo that hands out an
//! administrator login. Its users are treated as intruders from the start, so nothing has to be
//! named: whatever the service can run or connect to counts until it is allowed.
//!
//! Connections are opened and closed; nothing is sent. The only program started is a shell that
//! is told to exit.
use crate::reach::{self, Write};
use crate::workload::mounts;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

type Found = Vec<(&'static str, String, String)>;

const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh", "fish", "busybox"];
const FOLDERS: &[&str] = &["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/busybox"];
/// Any one that answers is a way out. Networks block some of these on purpose (often encrypted
/// DNS, port 443 of the resolvers), so they differ in operator, port, and address or name.
const INTERNET: &[&str] = &["1.1.1.1:53", "1.1.1.1:80", "1.1.1.1:443", "8.8.8.8:53", "8.8.8.8:443", "9.9.9.9:53", "9.9.9.9:443"];
const INTERNET_NAMES: &[&str] = &["example.com:443", "example.com:80", "github.com:443", "www.google.com:443"];
/// Remote login, web, files, databases, queues and container control.
const PORTS: &[u16] = &[22, 80, 443, 445, 2049, 2375, 2379, 3000, 3306, 5432, 5672, 6379, 6443, 8000, 8080, 8443, 9000, 9090, 9200, 10250, 27017];
/// Addresses tried on one network.
const HOSTS: u32 = 256;
const WORKERS: usize = 256;
/// A neighbour on the same network answers in milliseconds.
const NEAR: Duration = Duration::from_millis(300);
const FAR: Duration = Duration::from_secs(3);

pub fn audit(home: &Path, found: &mut Found, notes: &mut Vec<String>) {
    programs(home, found, notes);
    network(found, notes);
}

fn programs(home: &Path, found: &mut Found, notes: &mut Vec<String>) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut folders: Vec<PathBuf> = FOLDERS.iter().map(PathBuf::from).chain(std::env::split_paths(&path)).collect();
    folders.iter_mut().for_each(|f| *f = f.canonicalize().unwrap_or_default());
    let folders: BTreeSet<PathBuf> = folders.into_iter().filter(|f| f.is_absolute()).collect();
    let mut others = 0;
    for folder in &folders {
        others += std::fs::read_dir(folder).map_or(0, |d| d.flatten().filter(|e| e.path().is_file()).count());
        for shell in SHELLS {
            let program = folder.join(shell);
            let args: &[&str] = if *shell == "busybox" { &["sh", "-c", "exit 0"] } else { &["-c", "exit 0"] };
            let ran = Command::new(&program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
            if ran.is_ok_and(|s| s.success()) {
                let program = program.display().to_string();
                found.push(("program", program.clone(), format!("the shell {program} can be started")));
            }
        }
    }
    if others > 0 {
        notes.push(format!("{others} program(s) are in the usual folders; a service that can start programs can start these"));
    }
    let mounts = mounts();
    let here = std::env::current_dir().unwrap_or_default();
    let scratch: BTreeSet<&Path> = [Path::new("/tmp"), Path::new("/var/tmp"), Path::new("/dev/shm"), home, &here].into();
    for folder in scratch.into_iter().filter(|f| f.is_dir()) {
        let noexec = mounts.iter().filter(|m| folder.starts_with(&m.at)).max_by_key(|m| m.at.len()).is_some_and(|m| m.noexec);
        if !noexec && reach::probe_write(folder) == Write::Writable {
            let folder = folder.display().to_string();
            found.push(("program", format!("write:{folder}"), format!("a program put in {folder} can be started")));
        }
    }
}

struct Network {
    interface: String,
    first: u32,
    size: u64,
}

/// The networks this machine is attached to, from /proc/net/route: destinations without a gateway.
fn networks() -> Vec<Network> {
    let table = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(|n| u32::from_be_bytes(n.to_ne_bytes()));
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (first, gateway, mask) = (hex(f.get(1)?)?, hex(f.get(2)?)?, hex(f.get(7)?)?);
            (gateway == 0 && mask != 0).then(|| Network { interface: f[0].to_string(), first, size: u64::from(!mask) + 1 })
        })
        .collect()
}

fn network(found: &mut Found, notes: &mut Vec<String>) {
    let resolved: Vec<SocketAddr> = INTERNET_NAMES.iter().filter_map(|n| n.to_socket_addrs().ok()).flatten().collect();
    let internet: Vec<SocketAddr> = INTERNET.iter().filter_map(|a| a.parse().ok()).chain(resolved.iter().copied()).collect();
    if let Some(at) = connect_all(&internet, FAR).first() {
        found.push(("network", "internet".into(), format!("the internet can be reached ({at} accepts a connection)")));
    } else if !resolved.is_empty() {
        notes.push("names on the internet resolve here; DNS queries can carry data out even where no connection can".into());
    }
    let networks = networks();
    let interfaces: BTreeSet<&str> = networks.iter().map(|n| n.interface.as_str()).collect();
    if interfaces.len() > 1 {
        let names: Vec<&str> = interfaces.into_iter().collect();
        found.push(("network", "networks".into(), format!("the service is on {} networks ({})", names.len(), names.join(", "))));
    }

    let mut targets: BTreeSet<SocketAddr> = BTreeSet::new();
    for n in &networks {
        if n.size > u64::from(HOSTS) {
            notes.push(format!("the network on {} has {} addresses; the {HOSTS} around this one were tried", n.interface, n.size));
        }
        // The address this machine has there. Connecting a UDP socket sends nothing.
        let probe = SocketAddr::new(IpAddr::from(Ipv4Addr::from(n.first.wrapping_add(1))), 9);
        let own = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(probe).and_then(|()| s.local_addr()));
        let own = match own.map(|a| a.ip()) {
            Ok(IpAddr::V4(ip)) => u32::from(ip),
            _ => n.first,
        };
        let start = if n.size > u64::from(HOSTS) { own & !(HOSTS - 1) } else { n.first };
        for host in (0..n.size.min(u64::from(HOSTS)) as u32).map(|i| start.wrapping_add(i)).filter(|h| *h != own) {
            targets.extend(PORTS.iter().map(|p| SocketAddr::new(IpAddr::from(Ipv4Addr::from(host)), *p)));
        }
    }
    let mut open: BTreeSet<SocketAddr> = connect_all(&targets.into_iter().collect::<Vec<_>>(), NEAR).into_iter().collect();
    open.extend(connect_all(&named().into_iter().collect::<Vec<_>>(), FAR));
    found.extend(open.into_iter().map(|a| ("network", a.to_string(), format!("{a} accepts a connection from here"))));
    notes.push("systems beyond the service's own networks are tried only when named with --deny or in its settings".into());
}

/// Addresses that the service's own settings name: `tcp://10.0.0.7:5432`, `db:5432`, and what
/// Kubernetes puts in every container for each service.
fn named() -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    for (_, value) in std::env::vars_os() {
        let value = value.to_string_lossy().into_owned();
        for part in value.split([',', ' ', ';']) {
            let part = part.split_once("://").map_or(part, |(_, rest)| rest);
            let part = part.split(['/', '?', '#']).next().unwrap_or_default();
            let part = part.rsplit_once('@').map_or(part, |(_, host)| host);
            let port = part.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0));
            if port {
                out.extend(part.to_socket_addrs().into_iter().flatten().filter(|a| !a.ip().is_loopback()));
            }
        }
    }
    out
}

fn connect_all(targets: &[SocketAddr], wait: Duration) -> Vec<SocketAddr> {
    let next = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(targets.len()) {
            scope.spawn(|| {
                while let Some(to) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if TcpStream::connect_timeout(to, wait).is_ok() {
                        open.lock().unwrap_or_else(|e| e.into_inner()).push(*to);
                    }
                }
            });
        }
    });
    open.into_inner().unwrap_or_else(|e| e.into_inner())
}
