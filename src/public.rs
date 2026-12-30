//! `workload --public`: a service that strangers can log in to, such as a demo that hands out an
//! administrator login. Its users are treated as intruders from the start, so nothing has to be
//! named: whatever the service can run or connect to counts until it is allowed.
//!
//! Connections are opened and closed; nothing is sent. The only program started is a shell that
//! is told to exit.
use crate::cluster::{At, Service};
use crate::reach::{self, Write};
use crate::services::{self, Answer};
use crate::workload::mounts;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

type Found = Vec<(&'static str, String, String)>;

const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh", "fish", "busybox"];
/// Named first where an image holds many programs: what reaches other systems, brings in more
/// programs, gains rights or runs code.
const TOOLS: &[&str] = &["curl", "wget", "ssh", "nc", "ncat", "socat", "nmap", "apt", "apt-get", "apk", "dnf", "yum", "pip", "pip3", "npm", "sudo", "su", "perl", "python3", "node"];
const FOLDERS: &[&str] = &["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/busybox"];
/// Any one that answers is a way out. Networks block some of these on purpose (often encrypted
/// DNS, port 443 of the resolvers), so they differ in operator, port, and address or name.
const INTERNET: &[&str] = &["1.1.1.1:53", "1.1.1.1:80", "1.1.1.1:443", "8.8.8.8:53", "8.8.8.8:443", "9.9.9.9:53", "9.9.9.9:443", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:80", "[2001:4860:4860::8888]:53"];
/// The dot at the end keeps the resolver from trying them inside the local domain first.
const INTERNET_NAMES: &[(&str, u16)] = &[("example.com.", 443), ("example.com.", 80), ("github.com.", 443), ("www.google.com.", 443)];
/// Remote login, web, files, databases, queues and container control.
const PORTS: &[u16] = &[22, 80, 443, 445, 2049, 2375, 2379, 3000, 3306, 5432, 5672, 6379, 6443, 8000, 8080, 8443, 9000, 9090, 9200, 10250, 27017];
/// A block of addresses tried on one network is this many bits: 256 addresses.
const HOST_BITS: u32 = 8;
const WORKERS: usize = 200;
const NEAR: Duration = Duration::from_millis(300);
/// Long enough for a lost first packet to be sent again, which the kernel does after a second.
const SURE: Duration = Duration::from_millis(1200);
const FAR: Duration = Duration::from_secs(3);

pub fn audit(home: &Path, allow: &[String], cluster: &[Service], found: &mut Found, notes: &mut Vec<String>) -> Result<(), String> {
    programs(home, found);
    network(allow, cluster, found, notes)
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
        let rank = |p: &&PathBuf| TOOLS.iter().position(|t| p.file_name().is_some_and(|n| n == *t)).unwrap_or(TOOLS.len());
        let mut some: Vec<&PathBuf> = others.iter().collect();
        some.sort_by_key(rank);
        let some: Vec<String> = some.iter().take(8).map(|p| p.display().to_string()).collect();
        found.push(("program", "programs".into(), format!("{} other programs can be started, such as {}", others.len(), some.join(", "))));
    } else {
        found.extend(others.iter().map(|p| p.display().to_string()).map(|p| ("program", p.clone(), format!("the program {p} can be started"))));
    }
    let mounts = mounts();
    let here = std::env::current_dir().unwrap_or_default();
    let scratch: BTreeSet<&Path> = [Path::new("/tmp"), Path::new("/var/tmp"), Path::new("/dev/shm"), home, &here].into();
    // Any other place that is mounted can take a program too, as a cache kept in memory does.
    let places = mounts.iter().filter(|m| m.at != "/" && !m.at.starts_with("/proc") && !m.at.starts_with("/sys")).map(|m| Path::new(&m.at));
    let folders: BTreeSet<&Path> = scratch.into_iter().chain(places).filter(|f| f.is_dir()).collect();
    for folder in folders {
        let noexec = mounts.iter().filter(|m| folder.starts_with(&m.at)).max_by_key(|m| m.at.len()).is_some_and(|m| m.noexec);
        if !noexec && reach::probe_write(folder) == Write::Writable {
            let folder = folder.display().to_string();
            found.push(("program", format!("write:{folder}"), format!("a program put in {folder} can be started")));
        }
    }
}

/// A network to try: the address whose surroundings are tried, and the number of leading bits its
/// addresses share. `attached` when this machine has an address there, `direct` when it asks for the
/// others itself and not through a gateway, as some Kubernetes networks have it.
struct Network {
    interface: String,
    near: IpAddr,
    prefix: u32,
    attached: bool,
    direct: bool,
}

#[derive(Default)]
struct Routes {
    networks: Vec<Network>,
    own: BTreeSet<IpAddr>,
    /// Routes that lead beyond the networks this machine has an address on.
    beyond: BTreeSet<String>,
}

fn number(ip: IpAddr) -> (u128, u32) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// Whether both addresses share their first `prefix` bits.
fn together(a: IpAddr, b: IpAddr, prefix: u32) -> bool {
    let ((a, bits), (b, other)) = (number(a), number(b));
    bits == other && (a ^ b).checked_shr(bits - prefix.min(bits)).unwrap_or(0) == 0
}

/// This machine's IPv4 addresses: interface, address and the leading bits its network shares.
#[cfg(target_os = "linux")]
fn addresses() -> Result<Vec<(String, Ipv4Addr, u32)>, String> {
    use std::ffi::{CStr, c_char, c_void};
    /// `struct ifaddrs`, as glibc and musl have it.
    #[repr(C)]
    struct Item {
        next: *mut Item,
        name: *const c_char,
        flags: u32,
        address: *const SockaddrIn,
        mask: *const SockaddrIn,
        peer: *const c_void,
        data: *const c_void,
    }
    /// `struct sockaddr_in`; for another family only `family` is read.
    #[repr(C)]
    struct SockaddrIn {
        family: u16,
        port: u16,
        address: [u8; 4],
    }
    unsafe extern "C" {
        fn getifaddrs(first: *mut *mut Item) -> i32;
        fn freeifaddrs(first: *mut Item);
    }
    const AF_INET: u16 = 2;
    let (mut out, mut first) = (Vec::new(), std::ptr::null_mut());
    // SAFETY: on success `first` heads a list that stays valid until freeifaddrs. Every pointer is
    // checked for null, and an address is read as IPv4 only where its family says so.
    unsafe {
        if getifaddrs(&mut first) != 0 {
            return Err(format!("this machine's addresses could not be read: {}", std::io::Error::last_os_error()));
        }
        let mut at = first;
        while let Some(item) = at.as_ref() {
            if let (Some(address), Some(mask), false) = (item.address.as_ref(), item.mask.as_ref(), item.name.is_null())
                && address.family == AF_INET
            {
                // A second address can be named eth0:1; its interface is eth0.
                let name = CStr::from_ptr(item.name).to_string_lossy();
                let name = name.split(':').next().unwrap_or_default().to_string();
                out.push((name, Ipv4Addr::from(address.address), u32::from_be_bytes(mask.address).leading_ones()));
            }
            at = item.next;
        }
        freeifaddrs(first);
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn addresses() -> Result<Vec<(String, Ipv4Addr, u32)>, String> {
    Ok(Vec::new())
}

/// From this machine's addresses and /proc/net/route, ipv6_route and if_inet6. A route leads beyond
/// when it has a gateway or goes to more than the network of an address on its interface, as a
/// tunnel's does. Routes that refuse their traffic are no way anywhere.
fn routes() -> Result<Routes, String> {
    const REJECT: u32 = 0x200;
    let read = |name: &str| std::fs::read_to_string(format!("/proc/net/{name}")).unwrap_or_default();
    let hex = |s: Option<&&str>| s.and_then(|s| u32::from_str_radix(s, 16).ok());
    let v4 = |s: Option<&&str>| hex(s).map(|n| Ipv4Addr::from(n.to_ne_bytes()));
    let v6 = |s: Option<&&str>| s.and_then(|s| u128::from_str_radix(s, 16).ok()).map(Ipv6Addr::from);

    let mut own: Vec<(String, IpAddr, u32)> = addresses()?.into_iter().map(|(i, a, p)| (i, a.into(), p)).collect();
    for line in read("if_inet6").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let (Some(address), Some(prefix), Some(interface)) = (v6(f.first()), hex(f.get(2)), f.last()) {
            // Every interface has a link-local address; it is not a network of its own.
            if !address.is_unicast_link_local() {
                own.push((interface.to_string(), address.into(), prefix));
            }
        }
    }
    own.retain(|(_, address, _)| !address.is_loopback());

    // (interface, destination, prefix, gateway)
    let mut ways: Vec<(String, IpAddr, u32, bool)> = Vec::new();
    for line in read("route").lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(first), Some(gateway), Some(flags), Some(mask)) = (v4(f.get(1)), v4(f.get(2)), hex(f.get(3)), v4(f.get(7))) else { continue };
        if flags & REJECT == 0 {
            ways.push((f[0].to_string(), first.into(), u32::from(mask).leading_ones(), !gateway.is_unspecified()));
        }
    }
    for line in read("ipv6_route").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(first), Some(prefix), Some(gateway), Some(flags), Some(interface)) = (v6(f.first()), hex(f.get(1)), v6(f.get(4)), hex(f.get(8)), f.last()) else { continue };
        if flags & REJECT == 0 && !(prefix > 0 && (first.is_multicast() || first.is_unicast_link_local())) {
            ways.push((interface.to_string(), first.into(), prefix, !gateway.is_unspecified()));
        }
    }

    let mut r = Routes::default();
    let direct = |interface: &str, near: IpAddr, size: u32| {
        ways.iter().any(|(i, first, prefix, gateway)| i == interface && !gateway && (1..=size).contains(prefix) && together(near, *first, *prefix))
    };
    let own: Vec<_> = own.into_iter().map(|(i, near, size)| (direct(&i, near, size), i, near, size)).collect();
    for (interface, first, prefix, gateway) in ways.into_iter().filter(|w| w.0 != "lo" && w.0 != "*") {
        let local = own.iter().any(|(_, i, address, size)| *i == interface && prefix >= *size && together(*address, first, *size));
        if !gateway && local {
            continue;
        }
        r.beyond.insert(format!("{first}/{prefix} on {interface}"));
        if !gateway && prefix > 0 {
            r.networks.push(Network { interface, near: first, prefix, attached: false, direct: false });
        }
    }
    for (direct, interface, near, prefix) in own {
        r.own.insert(near);
        r.networks.push(Network { interface, near, prefix, attached: true, direct });
    }
    Ok(r)
}

/// Addresses to try on a network: all of a small one; of a
/// larger one the block around this machine and, as addresses are given out from the start, the
/// first block. And whether that was all of them.
fn neighbours(n: &Network) -> (BTreeSet<IpAddr>, bool) {
    let (near, bits) = number(n.near);
    // An address on its own, as Kubernetes networks give each pod: the others are near it, and are
    // reached through a route.
    let alone = n.prefix + 1 >= bits;
    let host_bits = if alone { HOST_BITS } else { bits - n.prefix };
    let block = |of: u128, bits: u32| {
        let start = if bits >= 128 { 0 } else { of >> bits << bits };
        (0..1u128 << bits.min(HOST_BITS)).map(move |i| start + i)
    };
    let around = block(near, host_bits.min(HOST_BITS));
    let first = block(near, host_bits);
    let address = |a: u128| if n.near.is_ipv4() { IpAddr::from(Ipv4Addr::from(a as u32)) } else { IpAddr::from(Ipv6Addr::from(a)) };
    (around.chain(first).map(address).collect(), !alone && host_bits <= HOST_BITS)
}

fn network(allow: &[String], cluster: &[Service], found: &mut Found, notes: &mut Vec<String>) -> Result<(), String> {
    let names = resolve(INTERNET_NAMES.iter().map(|(n, _)| n.to_string()).collect());
    let resolved: Vec<SocketAddr> = INTERNET_NAMES.iter().flat_map(|(n, port)| names.get(*n).into_iter().flatten().map(|ip| SocketAddr::new(*ip, *port))).collect();
    let internet: Vec<SocketAddr> = INTERNET.iter().filter_map(|a| a.parse().ok()).chain(resolved.iter().copied()).collect();
    if let Some(at) = connect_all(&internet, FAR)?.first() {
        found.push(("network", "internet".into(), format!("the internet can be reached ({at} accepts a connection)")));
    } else if !resolved.is_empty() {
        notes.push("names on the internet resolve here; DNS queries can carry data out even where no connection can".into());
    }
    let Routes { networks, own, beyond } = routes()?;
    if !beyond.is_empty() {
        let mut ways: Vec<&str> = beyond.iter().map(String::as_str).take(3).collect();
        if beyond.len() > ways.len() {
            ways.push("and more");
        }
        found.push(("network", "route".into(), format!("a route leads beyond the service's own network ({}), to systems this check does not know", ways.join(", "))));
    }
    let interfaces: BTreeSet<&str> = networks.iter().filter(|n| n.attached).map(|n| n.interface.as_str()).collect();
    if interfaces.len() > 1 {
        let names: Vec<&str> = interfaces.iter().copied().take(3).collect();
        let more = if interfaces.len() > names.len() { ", and more" } else { "" };
        found.push(("network", "networks".into(), format!("the service is on {} networks ({}{more})", interfaces.len(), names.join(", "))));
    }
    let mut targets: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut partly = BTreeSet::new();
    for n in &networks {
        let (near, all) = neighbours(n);
        if !all {
            partly.insert(format!("the network around {}/{} was tried in part, at {} addresses", n.near, n.prefix, near.len()));
        }
        targets.extend(near.into_iter().filter(|a| !own.contains(a)).flat_map(|a| PORTS.iter().map(move |p| SocketAddr::new(a, *p))));
    }
    if partly.len() > 5 {
        notes.push(format!("{} networks were tried in part", partly.len()));
    } else {
        notes.extend(partly);
    }
    // Docker answers names at 127.0.0.11 in every container.
    let here = services::ports_here()?.into_iter().filter(|a| a.ip() != IpAddr::from([127, 0, 0, 11]));
    targets.extend(here);
    let mut open = scan(&targets, &networks, &own, notes)?;
    open.extend(connect_all(&named(std::env::vars_os(), notes), FAR)?);
    let names = in_cluster(cluster, &own, notes);
    let mut left: Vec<SocketAddr> = names.keys().filter(|a| !open.contains(a)).copied().collect();
    let mut more = Vec::new();
    // A busy network loses some connections, so what gives no answer is tried again.
    for _ in 0..3 {
        let answers = try_all(&left, SURE, workers())?;
        more.extend(answers.iter().filter(|(_, a)| *a == Answer::Accepted).map(|(to, _)| *to));
        left = answers.into_iter().filter(|(_, a)| *a == Answer::Silent).map(|(to, _)| to).collect();
    }
    more.sort();
    let of = |a: &SocketAddr| names.get(a).map(|n| format!(" ({n} in the cluster)")).unwrap_or_default();
    found.extend(open.into_iter().map(|a| {
        let here = if a.ip().is_loopback() || own.contains(&a.ip()) { ", on this machine: allow it if it is the service itself" } else { "" };
        ("network", a.to_string(), format!("{a} accepts a connection from here{}{here}", of(&a)))
    }));
    // Told as one where there are many, and where that is how they were accepted, so that the
    // answer does not change with the number of services.
    const MANY: usize = 10;
    let one_by_one = more.iter().any(|a| allow.contains(&a.to_string()));
    let as_one = !more.is_empty() && allow.iter().any(|a| a == "services");
    if as_one || more.len() > MANY && !one_by_one {
        let mut some: Vec<String> = more.iter().map(|a| format!("{} at {a}", names[a])).collect();
        // Every cluster has these, so the others are told first.
        some.sort_by_key(|s| s.contains(".kube-system at "));
        some.truncate(5);
        found.push(("network", "services".into(), format!("{} addresses of the cluster's services accept a connection from here, such as {}", more.len(), some.join(", "))));
    } else {
        found.extend(more.iter().map(|a| ("network", a.to_string(), format!("{a} accepts a connection from here{}", of(a)))));
    }
    Ok(())
}

/// Where the cluster's services listen, and which service that is.
fn in_cluster(cluster: &[Service], own: &BTreeSet<IpAddr>, notes: &mut Vec<String>) -> BTreeMap<SocketAddr, String> {
    if cluster.is_empty() {
        if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
            notes.push("the cluster's other services were not looked for: list them with --cluster-services".into());
        }
        return BTreeMap::new();
    }
    // The search list completes the name.
    let full = |s: &Service| format!("{}.svc", s.name);
    let mut pods = BTreeMap::new();
    let hosts: Vec<String> = cluster.iter().filter(|s| matches!(s.at, At::Pods)).map(full).collect();
    // In parts, as each lookup takes a thread and a file. Where a whole part waits
    // for nothing, DNS is blocked here and the others would too.
    for part in hosts.chunks(64) {
        let start = Instant::now();
        let some = resolve(part.iter().cloned().collect());
        if some.is_empty() && start.elapsed() > FAR {
            break;
        }
        pods.extend(some);
    }
    let mut out = BTreeMap::new();
    let (mut elsewhere, mut unknown, mut common) = (0, 0, 0);
    for s in cluster {
        let at = match &s.at {
            At::Addresses(at) => at.clone(),
            At::Pods => pods.get(&full(s)).cloned().unwrap_or_default(),
            At::Elsewhere => {
                elsewhere += 1;
                continue;
            }
        };
        if at.is_empty() {
            unknown += 1;
            continue;
        }
        common += usize::from(!s.whole);
        let ports: BTreeSet<u16> = s.ports.iter().chain(PORTS.iter().filter(|_| !s.whole)).copied().collect();
        // This pod can be one behind the name; what listens in it is found above. A service's own
        // address can be on this machine too, as IPVS puts it there, and is tried.
        let pod = matches!(s.at, At::Pods);
        out.extend(at.iter().filter(|ip| !pod || !own.contains(ip)).flat_map(|ip| ports.iter().map(move |p| SocketAddr::new(*ip, *p)).collect::<Vec<_>>()).map(|a| (a, s.name.clone())));
    }
    notes.push(format!("{} of the {} services listed were tried", cluster.len() - elsewhere - unknown, cluster.len()));
    if unknown > 0 {
        notes.push(format!("{unknown} service(s) listed have no address of their own and their name does not resolve here: their pods were not tried"));
    }
    if elsewhere > 0 {
        notes.push(format!("{elsewhere} service(s) listed only stand for another name, often outside the cluster, and were not tried: name what matters with --deny"));
    }
    if common > 0 {
        notes.push(format!("{common} service(s) were tried at the ports the list gives and {} common ones, as it does not give the number of each", PORTS.len()));
    }
    out
}

/// The port each scheme stands for where a URL gives none.
const SCHEMES: &[(&str, u16)] = &[
    ("http", 80), ("https", 443), ("postgres", 5432), ("postgresql", 5432), ("mysql", 3306), ("mariadb", 3306), ("redis", 6379),
    ("rediss", 6379), ("mongodb", 27017), ("amqp", 5672), ("amqps", 5671), ("nats", 4222), ("ldap", 389), ("ldaps", 636), ("mqtt", 1883),
    ("cassandra", 9042), ("mssql", 1433), ("sqlserver", 1433), ("oracle", 1521), ("clickhouse", 8123), ("memcached", 11211), ("kafka", 9092),
    ("bolt", 7687), ("neo4j", 7687), ("smtp", 25), ("ssh", 22), ("sftp", 22), ("ftp", 21),
];

/// The addresses of `hosts`. Looked up side by side, and left after `LOOKUP`: where DNS is blocked,
/// one lookup can take most of a minute.
fn resolve(hosts: BTreeSet<String>) -> BTreeMap<String, Vec<IpAddr>> {
    const LOOKUP: Duration = Duration::from_secs(6);
    let look = |host: &str| -> Vec<IpAddr> { (host, 9).to_socket_addrs().into_iter().flatten().map(|a| a.ip()).collect() };
    let (send, receive) = std::sync::mpsc::channel();
    let end = Instant::now() + LOOKUP;
    let mut out = BTreeMap::new();
    for host in hosts {
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.insert(host, vec![ip]);
            continue;
        }
        let (send, name) = (send.clone(), host.clone());
        let started = std::thread::Builder::new().spawn(move || drop(send.send((name.clone(), look(&name)))));
        match started {
            // Neither joined, as a lookup can outlast this check, nor dropped: see `services::each`.
            Ok(thread) => std::mem::forget(thread),
            Err(_) => {
                let ips = look(&host);
                out.insert(host, ips);
            }
        }
    }
    drop(send);
    while let Ok((host, ips)) = receive.recv_timeout(end.saturating_duration_since(Instant::now())) {
        out.insert(host, ips);
    }
    out.retain(|_, ips| !ips.is_empty());
    out
}

/// Systems that the service's own settings name, this machine's among them: `tcp://10.0.0.7:5432`,
/// `db:5432`, `postgres://db/app`, `user@tcp(db:3306)/app`, `DB_HOST` with `DB_PORT`, and what
/// Kubernetes puts in every container for each service. A host without a port that is known is
/// tried on `PORTS`.
fn named(settings: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>, notes: &mut Vec<String>) -> Vec<SocketAddr> {
    let settings: BTreeMap<String, String> =
        settings.map(|(k, v)| (k.to_string_lossy().to_ascii_uppercase(), v.to_string_lossy().into_owned())).collect();
    let mut hosts: BTreeSet<(String, Vec<u16>)> = BTreeSet::new();
    let mut add = |host: &str, ports: &[u16]| {
        let host = host.trim_matches(['[', ']']);
        if !host.is_empty() {
            hosts.insert((host.to_string(), ports.to_vec()));
        }
    };
    for (name, value) in &settings {
        // Oracle writes jdbc:oracle:thin:@//db:1521/app.
        for token in value.replace("@//", "://").split([' ', ';', '(', ')', '=']) {
            // In postgres://a,b/app the scheme holds for each host before the path.
            let mut carried = None;
            for part in token.split(',') {
                let (scheme, rest) = part.split_once("://").map_or((carried, part), |(s, rest)| (Some(s), rest));
                carried = scheme.filter(|_| !rest.contains(['/', '?', '#']));
                let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
                let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
                let bare = rest.parse::<IpAddr>().is_ok();
                let with_port = rest.rsplit_once(':').filter(|_| !bare).and_then(|(host, port)| Some((host, port.parse::<u16>().ok().filter(|p| *p > 0)?)));
                if let Some((host, port)) = with_port {
                    add(host, &[port]);
                } else if let Some(scheme) = scheme {
                    // jdbc:postgresql and postgresql+asyncpg are postgresql.
                    let known = SCHEMES.iter().find(|(s, _)| scheme.split([':', '+']).any(|part| part.eq_ignore_ascii_case(s)));
                    add(rest, known.map_or(PORTS, |(_, port)| std::slice::from_ref(port)));
                }
            }
        }
        for ending in ["HOST", "HOSTS", "SERVER", "ADDR", "ADDRESS", "ENDPOINT"] {
            let Some(start) = name.strip_suffix(ending) else { continue };
            let port = settings.get(&format!("{start}PORT")).and_then(|p| p.trim().parse::<u16>().ok());
            for host in value.split([',', ' ']).filter(|h| h.parse::<IpAddr>().is_ok() || !h.contains(['/', ':', '@'])) {
                add(host, port.as_ref().map_or(PORTS, std::slice::from_ref));
            }
        }
    }
    let ips = resolve(hosts.iter().map(|(host, _)| host.clone()).collect());
    let unknown = hosts.iter().filter(|(host, _)| !ips.contains_key(host)).count();
    if unknown > 0 {
        notes.push(format!("{unknown} system(s) that the settings seem to name do not resolve here and were not tried"));
    }
    let known = hosts.iter().flat_map(|(host, ports)| ips.get(host).into_iter().flatten().flat_map(move |ip| ports.iter().map(|p| SocketAddr::new(*ip, *p))));
    known.filter(|a| !a.ip().is_unspecified()).collect::<BTreeSet<_>>().into_iter().collect()
}

/// How many connections to try at once: each takes an open file, and some are in use already.
fn workers() -> usize {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let files = limits.lines().find_map(|l| l.strip_prefix("Max open files")?.split_whitespace().next()?.parse::<usize>().ok());
    files.map_or(WORKERS, |n| n.saturating_sub(16).clamp(1, WORKERS))
}

fn try_all(targets: &[SocketAddr], wait: Duration, workers: usize) -> Result<Vec<(SocketAddr, Answer)>, String> {
    let results = Mutex::new(Vec::new());
    services::each(targets.len(), workers, |i| {
        let result = services::answer(targets[i], wait).map(|answer| (targets[i], answer));
        results.lock().unwrap_or_else(|e| e.into_inner()).push(result);
    });
    results.into_inner().unwrap_or_else(|e| e.into_inner()).into_iter().collect()
}

fn connect_all(targets: &[SocketAddr], wait: Duration) -> Result<Vec<SocketAddr>, String> {
    Ok(try_all(targets, wait, workers())?.into_iter().filter(|(_, a)| *a == Answer::Accepted).map(|(to, _)| to).collect())
}

/// IPv4 addresses on this machine's own networks that have answered the question who has them,
/// whatever their firewall does. None where the system does not show it.
fn present() -> Option<BTreeSet<IpAddr>> {
    let table = std::fs::read_to_string("/proc/net/arp").ok()?;
    let complete = |f: &[&str]| f.get(2).and_then(|x| u32::from_str_radix(x.trim_start_matches("0x"), 16).ok()).is_some_and(|x| x & 2 != 0);
    Some(table.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>()).filter(|f| complete(f)).filter_map(|f| f[0].parse().ok()).collect())
}

/// Which `targets` accept a connection. Trying every port of every address at once overflows the
/// kernel's table of neighbours, and then it drops connections that would have opened. So the
/// machines on this one's own networks are found first, a few at a time, and an address counts as
/// empty only when the system says so.
fn scan(targets: &BTreeSet<SocketAddr>, networks: &[Network], own: &BTreeSet<IpAddr>, notes: &mut Vec<String>) -> Result<BTreeSet<SocketAddr>, String> {
    const GENTLE: usize = 64;
    const ROUNDS: usize = 6;
    /// The system asks three times, a second apart.
    const ASK: Duration = Duration::from_secs(4);
    let direct = |ip: IpAddr| ip.is_ipv4() && networks.iter().any(|n| n.direct && n.prefix < 31 && together(n.near, ip, n.prefix));
    let mut left: BTreeSet<IpAddr> = targets.iter().map(|t| t.ip()).filter(|ip| direct(*ip)).collect();
    let mut live: BTreeSet<IpAddr> = targets.iter().map(|t| t.ip()).filter(IpAddr::is_loopback).collect();
    let mut empty = BTreeSet::new();
    for round in 1.. {
        let before = left.len();
        let doors: Vec<SocketAddr> = left.iter().map(|ip| SocketAddr::new(*ip, PORTS[0])).collect();
        for (to, answer) in try_all(&doors, ASK, workers().min(GENTLE))? {
            match answer {
                Answer::Accepted | Answer::Refused => live.insert(to.ip()),
                Answer::Absent => empty.insert(to.ip()),
                Answer::Silent => false,
            };
        }
        live.extend(left.intersection(&present().unwrap_or_default()));
        left.retain(|ip| !live.contains(ip) && !empty.contains(ip));
        // Where nothing more is learned, something such as a firewall here keeps it from being asked.
        if left.is_empty() || left.len() == before {
            break;
        }
        if round == ROUNDS {
            return Err(format!("{} address(es) on the service's own networks could not be looked for: this machine's network is too busy", left.len()));
        }
    }
    let (sure, mut rest): (Vec<_>, Vec<_>) = targets.iter().copied().filter(|t| !empty.contains(&t.ip()) || live.contains(&t.ip())).partition(|t| live.contains(&t.ip()));
    let mut answers = try_all(&sure, SURE, workers())?;
    for _ in 0..2 {
        let (silent, told): (Vec<_>, Vec<_>) = try_all(&rest, NEAR, workers())?.into_iter().partition(|(_, a)| *a == Answer::Silent);
        answers.extend(told);
        rest = silent.into_iter().map(|(to, _)| to).collect();
    }
    let told: BTreeSet<IpAddr> = answers.iter().map(|(to, _)| to.ip()).collect();
    let mute = rest.iter().map(|t| t.ip()).filter(|ip| !told.contains(ip)).collect::<BTreeSet<_>>().len();
    if mute > 0 {
        notes.push(format!("{mute} address(es) gave no answer of any kind, as where nobody is there or a firewall drops it: only {} common ports were tried on them", PORTS.len()));
    }
    every_port(&mut answers, own, notes)?;
    Ok(answers.into_iter().filter(|(_, a)| *a == Answer::Accepted).map(|(to, _)| to).collect())
}

/// Try the ports that are left on each machine that answers, as a database can be on any. One that
/// says no to a closed port is done in seconds; one that says nothing would take an hour.
fn every_port(answers: &mut Vec<(SocketAddr, Answer)>, own: &BTreeSet<IpAddr>, notes: &mut Vec<String>) -> Result<(), String> {
    const MACHINES: usize = 32;
    // What listens on this machine is known already.
    let here = |ip: &IpAddr| ip.is_loopback() || own.contains(ip);
    let quiet: BTreeSet<IpAddr> = answers.iter().filter(|(_, a)| *a == Answer::Silent).map(|(to, _)| to.ip()).collect();
    let (told, some): (BTreeSet<IpAddr>, BTreeSet<IpAddr>) =
        answers.iter().map(|(to, _)| to.ip()).filter(|ip| !here(ip)).partition(|ip| !quiet.contains(ip));
    let mut partly = some.len();
    for (n, ip) in told.iter().enumerate() {
        let left: Vec<SocketAddr> = (1..=u16::MAX).filter(|p| !PORTS.contains(p)).map(|p| SocketAddr::new(*ip, p)).collect();
        // In parts: a machine that begins to say nothing, or goes away, is left at that.
        let mut whole = n < MACHINES;
        for part in left.chunks(500).take_while(|_| n < MACHINES) {
            let tried = try_all(part, SURE, workers())?;
            whole = tried.iter().filter(|(_, a)| !matches!(a, Answer::Accepted | Answer::Refused)).count() <= part.len() / 10;
            answers.extend(tried);
            if !whole {
                break;
            }
        }
        partly += usize::from(!whole);
    }
    if partly > 0 {
        notes.push(format!("{partly} machine(s) were not tried at every port, only at {} common ones or a part, as they stopped answering, do not answer at closed ports, or are more than {MACHINES}", PORTS.len()));
    }
    Ok(())
}
