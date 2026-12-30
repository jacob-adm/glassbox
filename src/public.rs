//! `workload --public`: a service that strangers can log in to, such as a demo that hands out an
//! administrator login. Its users are treated as intruders from the start, so nothing has to be
//! named: whatever the service can run or connect to counts until it is allowed.
//!
//! Connections are opened and closed; nothing is sent. The only program started is a shell that
//! is told to exit.
use crate::reach::{self, Write};
use crate::services;
use crate::workload::mounts;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

type Found = Vec<(&'static str, String, String)>;

const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh", "fish", "busybox"];
const FOLDERS: &[&str] = &["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/busybox"];
/// Any one that answers is a way out. Networks block some of these on purpose (often encrypted
/// DNS, port 443 of the resolvers), so they differ in operator, port, and address or name.
const INTERNET: &[&str] = &["1.1.1.1:53", "1.1.1.1:80", "1.1.1.1:443", "8.8.8.8:53", "8.8.8.8:443", "9.9.9.9:53", "9.9.9.9:443", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:80", "[2001:4860:4860::8888]:53"];
const INTERNET_NAMES: &[&str] = &["example.com:443", "example.com:80", "github.com:443", "www.google.com:443"];
/// Remote login, web, files, databases, queues and container control.
const PORTS: &[u16] = &[22, 80, 443, 445, 2049, 2375, 2379, 3000, 3306, 5432, 5672, 6379, 6443, 8000, 8080, 8443, 9000, 9090, 9200, 10250, 27017];
/// A block of addresses tried on one network is this many bits: 256 addresses.
const HOST_BITS: u32 = 8;
const WORKERS: usize = 200;
/// A neighbour on the same network answers in milliseconds.
const NEAR: Duration = Duration::from_millis(300);
const FAR: Duration = Duration::from_secs(3);

pub fn audit(home: &Path, found: &mut Found, notes: &mut Vec<String>) -> Result<(), String> {
    programs(home, found);
    network(found, notes)
}

fn programs(home: &Path, found: &mut Found) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut folders: Vec<PathBuf> = FOLDERS.iter().map(PathBuf::from).chain(std::env::split_paths(&path)).collect();
    folders.iter_mut().for_each(|f| *f = f.canonicalize().unwrap_or_default());
    let folders: BTreeSet<PathBuf> = folders.into_iter().filter(|f| f.is_absolute()).collect();
    let myself = std::env::current_exe().and_then(|p| p.canonicalize()).unwrap_or_default();
    let mut shells = BTreeSet::new();
    let mut others = BTreeSet::new();
    for folder in &folders {
        for shell in SHELLS {
            let program = folder.join(shell);
            let args: &[&str] = if *shell == "busybox" { &["sh", "-c", "exit 0"] } else { &["-c", "exit 0"] };
            let ran = Command::new(&program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
            if ran.is_ok_and(|s| s.success()) && shells.insert(program.canonicalize().unwrap_or(program.clone())) {
                let program = program.display().to_string();
                found.push(("program", program.clone(), format!("the shell {program} can be started")));
            }
        }
        // Many names can be links to one program.
        let files = std::fs::read_dir(folder).into_iter().flatten().flatten().filter_map(|e| e.path().canonicalize().ok());
        others.extend(files.filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)));
    }
    others.retain(|p| !shells.contains(p) && *p != myself);
    if others.len() > 20 {
        let some: Vec<String> = others.iter().take(3).map(|p| p.display().to_string()).collect();
        found.push(("program", "programs".into(), format!("{} other programs can be started, such as {}", others.len(), some.join(", "))));
    } else {
        found.extend(others.iter().map(|p| p.display().to_string()).map(|p| ("program", p.clone(), format!("the program {p} can be started"))));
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

/// A network this machine is attached to: its interface, this machine's address there and the
/// number of leading bits its addresses share.
struct Network {
    interface: String,
    own: IpAddr,
    prefix: u32,
}

/// (networks this machine is attached to, routes that lead beyond them), from /proc/net/route,
/// ipv6_route and if_inet6. A route leads beyond when it has a gateway or covers every address.
fn routes() -> (Vec<Network>, BTreeSet<String>) {
    let read = |name: &str| std::fs::read_to_string(format!("/proc/net/{name}")).unwrap_or_default();
    let (mut networks, mut beyond) = (Vec::new(), BTreeSet::new());
    let v4 = |s: &str| u32::from_str_radix(s, 16).ok().map(|n| Ipv4Addr::from(n.to_ne_bytes()));
    for line in read("route").lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(first), Some(gateway), Some(mask)) = (f.get(1).and_then(|s| v4(s)), f.get(2).and_then(|s| v4(s)), f.get(7).and_then(|s| v4(s))) else { continue };
        let prefix = u32::from(mask).leading_ones();
        if !gateway.is_unspecified() || prefix == 0 {
            beyond.insert(format!("{first}/{prefix} on {}", f[0]));
            continue;
        }
        // The address this machine has there. Connecting a UDP socket sends nothing.
        let there = SocketAddr::from((Ipv4Addr::from(u32::from(first).wrapping_add(1)), 9));
        let own = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(there).and_then(|()| s.local_addr()));
        networks.push(Network { interface: f[0].to_string(), own: own.map_or(IpAddr::from(first), |a| a.ip()), prefix });
    }
    let v6 = |s: &str| u128::from_str_radix(s, 16).ok().map(Ipv6Addr::from);
    for line in read("ipv6_route").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(first), Some(gateway), Some(interface)) = (f.first().and_then(|s| v6(s)), f.get(4).and_then(|s| v6(s)), f.last()) else { continue };
        let prefix = f.get(1).and_then(|p| u32::from_str_radix(p, 16).ok()).unwrap_or(0);
        if *interface != "lo" && (!gateway.is_unspecified() || prefix == 0) {
            beyond.insert(format!("{first}/{prefix} on {interface}"));
        }
    }
    for line in read("if_inet6").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(own), Some(prefix), Some(interface)) = (f.first().and_then(|s| v6(s)), f.get(2).and_then(|p| u32::from_str_radix(p, 16).ok()), f.last()) else { continue };
        // Every interface has a link-local address; it is not a network of its own.
        if !own.is_loopback() && !own.is_unicast_link_local() {
            networks.push(Network { interface: interface.to_string(), own: IpAddr::from(own), prefix });
        }
    }
    (networks, beyond)
}

/// Addresses to try on a network, without this machine's own: all of a small one; of a
/// larger one the block around this machine and, as addresses are given out from the start, the
/// first block. And whether that was all of them.
fn neighbours(n: &Network) -> (BTreeSet<IpAddr>, bool) {
    let (own, bits) = match n.own {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    };
    // An address on its own, as Kubernetes networks give each pod: the others are near it, and are
    // reached through a route.
    let alone = n.prefix + 1 >= bits;
    let host_bits = if alone { HOST_BITS } else { bits - n.prefix };
    let block = |of: u128, bits: u32| {
        let start = if bits >= 128 { 0 } else { of >> bits << bits };
        (0..1u128 << bits.min(HOST_BITS)).map(move |i| start + i)
    };
    let around = block(own, host_bits.min(HOST_BITS));
    let first = block(own, host_bits);
    let address = |a: u128| if n.own.is_ipv4() { IpAddr::from(Ipv4Addr::from(a as u32)) } else { IpAddr::from(Ipv6Addr::from(a)) };
    (around.chain(first).filter(|a| *a != own).map(address).collect(), !alone && host_bits <= HOST_BITS)
}

fn network(found: &mut Found, notes: &mut Vec<String>) -> Result<(), String> {
    let resolved: Vec<SocketAddr> = INTERNET_NAMES.iter().filter_map(|n| n.to_socket_addrs().ok()).flatten().collect();
    let internet: Vec<SocketAddr> = INTERNET.iter().filter_map(|a| a.parse().ok()).chain(resolved.iter().copied()).collect();
    if let Some(at) = connect_all(&internet, FAR)?.first() {
        found.push(("network", "internet".into(), format!("the internet can be reached ({at} accepts a connection)")));
    } else if !resolved.is_empty() {
        notes.push("names on the internet resolve here; DNS queries can carry data out even where no connection can".into());
    }
    let (networks, beyond) = routes();
    if !beyond.is_empty() {
        let ways: Vec<&str> = beyond.iter().map(String::as_str).collect();
        found.push(("network", "route".into(), format!("a route leads beyond the service's own network ({}), to systems this check does not know", ways.join(", "))));
    }
    let interfaces: BTreeSet<&str> = networks.iter().map(|n| n.interface.as_str()).collect();
    if interfaces.len() > 1 {
        let names: Vec<&str> = interfaces.into_iter().collect();
        found.push(("network", "networks".into(), format!("the service is on {} networks ({})", names.len(), names.join(", "))));
    }
    let own: BTreeSet<IpAddr> = networks.iter().map(|n| n.own).collect();
    let mut targets: BTreeSet<SocketAddr> = BTreeSet::new();
    for n in &networks {
        let (near, all) = neighbours(n);
        if !all {
            notes.push(format!("the network on {} ({}/{}) was tried in part, at {} addresses", n.interface, n.own, n.prefix, near.len()));
        }
        targets.extend(near.into_iter().filter(|a| !own.contains(a)).flat_map(|a| PORTS.iter().map(move |p| SocketAddr::new(a, *p))));
    }
    let mut open: BTreeSet<SocketAddr> = connect_all(&targets.into_iter().collect::<Vec<_>>(), NEAR)?.into_iter().collect();
    open.extend(connect_all(&named(std::env::vars_os()).into_iter().filter(|a| !own.contains(&a.ip())).collect::<Vec<_>>(), FAR)?);
    found.extend(open.into_iter().map(|a| ("network", a.to_string(), format!("{a} accepts a connection from here"))));
    Ok(())
}

/// The port each scheme stands for where a URL gives none.
const SCHEMES: &[(&str, u16)] = &[
    ("http", 80), ("https", 443), ("postgres", 5432), ("postgresql", 5432), ("mysql", 3306), ("mariadb", 3306), ("redis", 6379),
    ("rediss", 6379), ("mongodb", 27017), ("amqp", 5672), ("amqps", 5671), ("nats", 4222), ("ldap", 389), ("ldaps", 636), ("mqtt", 1883),
];

/// Systems that the service's own settings name, without this machine: `tcp://10.0.0.7:5432`,
/// `db:5432`, `postgres://db/app`, `user@tcp(db:3306)/app`, `DB_HOST` with `DB_PORT`, and what
/// Kubernetes puts in every container for each service. A host without a port is tried on `PORTS`.
fn named(settings: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> BTreeSet<SocketAddr> {
    let settings: BTreeMap<String, String> =
        settings.map(|(k, v)| (k.to_string_lossy().to_ascii_uppercase(), v.to_string_lossy().into_owned())).collect();
    let mut out = BTreeSet::new();
    let mut add = |host: &str, ports: &[u16]| {
        let host = host.trim_matches(['[', ']']);
        if let Some(first) = ports.first().filter(|_| !host.is_empty()) {
            let ips: Vec<IpAddr> = (host, *first).to_socket_addrs().into_iter().flatten().map(|a| a.ip()).collect();
            out.extend(ips.iter().filter(|ip| !ip.is_loopback() && !ip.is_unspecified()).flat_map(|ip| ports.iter().map(|p| SocketAddr::new(*ip, *p))));
        }
    };
    for (name, value) in &settings {
        for part in value.split([',', ' ', ';', '(', ')']) {
            let (scheme, rest) = part.split_once("://").unwrap_or(("", part));
            let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
            let with_port = rest.rsplit_once(':').and_then(|(host, port)| Some((host, port.parse::<u16>().ok().filter(|p| *p > 0)?)));
            if let Some((host, port)) = with_port {
                add(host, &[port]);
            } else if let Some((_, port)) = SCHEMES.iter().find(|(s, _)| scheme.eq_ignore_ascii_case(s)) {
                add(rest, &[*port]);
            }
        }
        for ending in ["HOST", "HOSTS", "SERVER", "ADDR", "ADDRESS", "ENDPOINT"] {
            let Some(start) = name.strip_suffix(ending) else { continue };
            let port = settings.get(&format!("{start}PORT")).and_then(|p| p.trim().parse::<u16>().ok());
            for host in value.split([',', ' ']).filter(|h| !h.contains(['/', ':', '@'])) {
                add(host, port.as_ref().map_or(PORTS, std::slice::from_ref));
            }
        }
    }
    out
}

/// How many connections to try at once: each takes an open file, and some are in use already.
fn workers() -> usize {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let files = limits.lines().find_map(|l| l.strip_prefix("Max open files")?.split_whitespace().next()?.parse::<usize>().ok());
    files.map_or(WORKERS, |n| n.saturating_sub(16).clamp(1, WORKERS))
}

fn connect_all(targets: &[SocketAddr], wait: Duration) -> Result<Vec<SocketAddr>, String> {
    let results = Mutex::new(Vec::new());
    services::each(targets.len(), workers(), |i| {
        let result = services::accepts(targets[i], wait).map(|yes| yes.then_some(targets[i]));
        results.lock().unwrap_or_else(|e| e.into_inner()).push(result);
    });
    let results: Result<Vec<_>, String> = results.into_inner().unwrap_or_else(|e| e.into_inner()).into_iter().collect();
    Ok(results?.into_iter().flatten().collect())
}
