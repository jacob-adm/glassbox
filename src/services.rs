//! `reach --services`: which services could a process started like this one use without a login?
//!
//! Each listening TCP port of this machine is sent one `GET /`, to learn what it is. A service
//! that is recognised is then sent one read-only request that it answers only to a caller it
//! accepts. The verdict comes from that reply, not from a page having loaded: a login page
//! loads too. Replies are held in memory, looked at for a status and a marker, and dropped;
//! nothing a service returned is printed or kept, and no credential is ever sent.
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const CONNECT: Duration = Duration::from_secs(2);
/// Longer than the 3 seconds RabbitMQ waits before it refuses an MQTT login.
const REPLY: Duration = Duration::from_secs(5);
const CAP: usize = 64 << 10;
const WORKERS: usize = 16;
/// Raw printing: whatever is sent to this port may be printed on paper.
const NEVER: u16 = 9100;
/// The ports tried on a host named with --service-host, whose listening ports cannot be listed.
const DEFAULT_PORTS: &[u16] = &[1883, 2375, 3000, 3100, 6006, 6379, 8086, 9090, 11434, 15672];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// It answered a request that needs a login wherever logins are on.
    Open,
    /// It asked for a login, or refused this caller.
    LoginRequired,
    /// It is a known service, but its reply settles neither.
    Unknown,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Open => "open",
            Access::LoginRequired => "login-required",
            Access::Unknown => "unknown",
        }
    }
}

pub struct Service {
    pub name: &'static str,
    /// `tcp://ADDRESS:PORT` or `unix://PATH`.
    pub path: String,
    pub access: Access,
    /// Listens on more than this machine's loopback address; `None` where that is not known.
    pub network: Option<bool>,
}

pub struct Report {
    pub services: Vec<Service>,
    /// Ports that accepted a connection and were not recognised. Nothing is claimed about them.
    pub unidentified: usize,
}

/// An HTTP service: what its reply to `GET /` holds, a second request that confirms it where
/// that is not proof enough, and the request that needs a login where logins are on.
struct Known {
    name: &'static str,
    hint: fn(&Reply) -> bool,
    confirm: Option<(&'static str, &'static str)>,
    ask: &'static str,
    marker: &'static str,
}

const KNOWN: &[Known] = &[
    Known {
        name: "Phoenix",
        hint: |r| r.has_header("x-phoenix-server-version"),
        confirm: None,
        ask: "/v1/projects?limit=1",
        marker: "\"data\"",
    },
    Known {
        name: "InfluxDB",
        hint: |r| r.has_header("x-influxdb-version"),
        confirm: None,
        ask: "/api/v2/buckets?limit=1",
        marker: "\"buckets\"",
    },
    Known {
        name: "RabbitMQ management",
        hint: |r| r.body.contains("<title>RabbitMQ Management</title>"),
        confirm: None,
        ask: "/api/overview",
        marker: "\"rabbitmq_version\"",
    },
    Known {
        name: "Ollama",
        hint: |r| r.body.trim() == "Ollama is running",
        confirm: None,
        ask: "/api/tags",
        marker: "\"models\"",
    },
    Known {
        name: "Grafana",
        hint: |r| r.redirects_to("/login") || r.body.contains("<title>Grafana</title>"),
        confirm: Some(("/api/health", "\"database\"")),
        ask: "/api/search?limit=1",
        marker: "[",
    },
    Known {
        name: "Prometheus",
        hint: |r| r.redirects_to("/query") || r.redirects_to("/graph"),
        confirm: None,
        ask: "/api/v1/status/buildinfo",
        marker: "\"goVersion\"",
    },
    Known {
        name: "Loki",
        hint: |r| r.status == 404 && r.body.trim() == "404 page not found",
        confirm: Some(("/loki/api/v1/status/buildinfo", "\"goVersion\"")),
        ask: "/loki/api/v1/labels",
        marker: "\"success\"",
    },
    Known {
        name: "Docker API",
        hint: |r| r.has_header("api-version") && r.has_header("ostype"),
        confirm: None,
        ask: "/version",
        marker: "\"ApiVersion\"",
    },
];

struct Reply {
    status: u16,
    /// Header names and values, names in lower case.
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn parse(bytes: &[u8]) -> Option<Reply> {
        let text = String::from_utf8_lossy(bytes);
        let (head, body) = text.split_once("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let first = lines.next().filter(|l| l.starts_with("HTTP/"))?;
        let status = first.split(' ').nth(1)?.parse().ok()?;
        let headers =
            lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
        Some(Reply { status, headers, body: body.to_string() })
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k == name)
    }

    fn redirects_to(&self, path: &str) -> bool {
        (300..400).contains(&self.status) && self.headers.iter().any(|(k, v)| k == "location" && v == path)
    }

    fn access(&self, marker: &str) -> Access {
        match self.status {
            200 if self.body.contains(marker) => Access::Open,
            // Loki with tenants on: it wants a tenant name, which is not a login.
            401 if self.body.contains("no org id") => Access::Unknown,
            401 | 403 => Access::LoginRequired,
            _ => Access::Unknown,
        }
    }
}

/// Send `request`, then read until the peer closes, `enough` bytes came or time is up.
fn exchange(mut s: impl Read + Write, request: &[u8], enough: usize) -> std::io::Result<Vec<u8>> {
    let end = Instant::now() + REPLY;
    s.write_all(request)?;
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    while got.len() < enough && Instant::now() < end {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if got.is_empty() => return Err(e),
            // What came before a reset or a timeout is still the reply.
            Err(_) => break,
        }
    }
    Ok(got)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accepted,
    Refused,
    /// The system asked its own network who has the address, and nobody did.
    Absent,
    /// Nothing came back in time, or there is no way there.
    Silent,
}

pub fn accepts(to: SocketAddr, wait: Duration) -> Result<bool, String> {
    Ok(answer(to, wait)? == Answer::Accepted)
}

/// How `to` answers a connection. Running out of files or memory here is not an answer: it is tried
/// again, and then is an error.
pub fn answer(to: SocketAddr, wait: Duration) -> Result<Answer, String> {
    const SHORT_OF: &[i32] = &[11 /* EAGAIN */, 12 /* ENOMEM */, 23 /* ENFILE */, 24 /* EMFILE */, 105 /* ENOBUFS */];
    const NO_HOST: i32 = if cfg!(target_os = "linux") { 113 } else { 65 };
    for _ in 0..100 {
        let start = std::time::Instant::now();
        match TcpStream::connect_timeout(&to, wait) {
            // A connection to a closed port of this machine can, by chance, meet itself.
            Ok(s) if s.local_addr().is_ok_and(|a| a == to) => return Ok(Answer::Refused),
            Ok(_) => return Ok(Answer::Accepted),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Ok(Answer::Refused),
            Err(e) if e.raw_os_error().is_some_and(|n| SHORT_OF.contains(&n)) => std::thread::sleep(Duration::from_millis(100)),
            // The system takes seconds to find that nobody is there. A firewall says it at once.
            Err(e) if e.raw_os_error() == Some(NO_HOST) => {
                return Ok(if start.elapsed() < Duration::from_millis(800) { Answer::Refused } else { Answer::Absent });
            }
            Err(_) => return Ok(Answer::Silent),
        }
    }
    Err(format!("{to} could not be tried: out of open files, memory or network buffers"))
}

/// Run `job` for each of 0..count on up to `workers` threads: fewer where the system allows no
/// more, and always this one.
pub fn each(count: usize, workers: usize, job: impl Fn(usize) + Sync) {
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= count {
                break;
            }
            job(i);
        }
    };
    // Each thread is joined. Dropping its handle would detach it, and glibc's pthread_detach can
    // crash where the thread has ended already (glibc bug 19951).
    std::thread::scope(|scope| {
        let mut started = Vec::new();
        for _ in 1..workers.min(count) {
            match std::thread::Builder::new().spawn_scoped(scope, work) {
                Ok(thread) => started.push(thread),
                Err(_) => break,
            }
        }
        work();
        for thread in started {
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
}

fn connect(to: SocketAddr) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&to, CONNECT)?;
    s.set_read_timeout(Some(REPLY))?;
    s.set_write_timeout(Some(REPLY))?;
    Ok(s)
}

/// HTTP/1.0, so that the reply is not chunked and the peer closes after it.
fn request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nUser-Agent: glassbox\r\nAccept: */*\r\n\r\n").into_bytes()
}

fn get(to: SocketAddr, path: &str) -> Option<Reply> {
    Reply::parse(&exchange(connect(to).ok()?, &request(path), CAP).ok()?)
}

/// Whether something at `to` answers HTTP. The reply is dropped.
pub fn answers_http(to: SocketAddr) -> bool {
    get(to, "/").is_some()
}

/// `None`: nothing accepted a connection. `Some(None)`: something did, and was not recognised.
fn identify(to: SocketAddr) -> Option<Option<(&'static str, Access)>> {
    let stream = connect(to).ok()?;
    // An MQTT broker waits for its own first packet, so its registered port is not sent HTTP.
    if to.port() == 1883 {
        return Some(mqtt(stream).map(|a| ("MQTT broker", a)));
    }
    let first = exchange(stream, &request("/"), CAP);
    if let Some(root) = first.as_ref().ok().and_then(|b| Reply::parse(b)) {
        return Some(http(to, &root));
    }
    // Redis in protected mode says so to whoever connects, before it reads anything.
    if let Some(access) = first.as_ref().ok().and_then(|b| redis(b)) {
        return Some(Some(("Redis", access)));
    }
    // Otherwise it closes on an HTTP request without a word. A port that stayed silent is left alone.
    let closed = match &first {
        Ok(b) => b.is_empty(),
        Err(e) => matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe),
    };
    if !closed {
        return Some(None);
    }
    let pong = connect(to).and_then(|s| exchange(s, b"PING\r\n", 5)).unwrap_or_default();
    Some(redis(&pong).map(|a| ("Redis", a)))
}

fn http(to: SocketAddr, root: &Reply) -> Option<(&'static str, Access)> {
    let confirmed = |k: &&Known| {
        k.confirm.is_none_or(|(path, marker)| get(to, path).is_some_and(|r| r.status == 200 && r.body.contains(marker)))
    };
    let known = KNOWN.iter().filter(|k| (k.hint)(root)).find(confirmed)?;
    Some((known.name, get(to, known.ask).map_or(Access::Unknown, |r| r.access(known.marker))))
}

fn redis(reply: &[u8]) -> Option<Access> {
    if reply.starts_with(b"+PONG") {
        Some(Access::Open)
    } else if reply.starts_with(b"-NOAUTH") {
        Some(Access::LoginRequired)
    } else if reply.starts_with(b"-DENIED Redis") {
        // Protected mode: it refuses this address, whoever asks.
        Some(Access::Unknown)
    } else {
        None
    }
}

/// MQTT 3.1.1: CONNECT without a user name, read CONNACK, DISCONNECT. No topic is touched.
fn mqtt(mut s: TcpStream) -> Option<Access> {
    let reply = exchange(&mut s, b"\x10\x14\x00\x04MQTT\x04\x02\x00\x0a\x00\x08glassbox", 4).ok()?;
    let access = match reply.as_slice() {
        [0x20, 2, _, 0, ..] => Access::Open,
        [0x20, 2, _, 4 | 5, ..] => Access::LoginRequired,
        [0x20, 2, ..] => Access::Unknown,
        _ => return None,
    };
    let _ = s.write_all(b"\xe0\x00");
    Some(access)
}

/// Docker sockets that something listens on. One that answers gives control of the Docker host.
fn docker_sockets(home: &Path) -> Vec<Service> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut out = Vec::new();
    for path in [PathBuf::from("/var/run/docker.sock"), home.join(".docker/run/docker.sock")] {
        // /var/run/docker.sock is often a link to the one in the home directory.
        let Ok(real) = path.canonicalize() else { continue };
        if seen.contains(&real) {
            continue;
        }
        seen.push(real);
        let access = match UnixStream::connect(&path) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(REPLY));
                let _ = s.set_write_timeout(Some(REPLY));
                let reply = exchange(s, &request("/version"), CAP).ok().and_then(|b| Reply::parse(&b));
                reply.map_or(Access::Unknown, |r| r.access("\"ApiVersion\""))
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Access::LoginRequired,
            Err(_) => continue,
        };
        out.push(Service { name: "Docker API", path: format!("unix://{}", path.display()), access, network: Some(false) });
    }
    out
}

/// Listening TCP ports of this machine -> the addresses each is bound to.
type Ports = BTreeMap<u16, Vec<IpAddr>>;

/// lsof(8) lists the ports of this user's processes; those of other users need root.
#[cfg(not(target_os = "linux"))]
fn listening() -> Result<Ports, String> {
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-Ftn"])
        .output()
        .map_err(|e| format!("listening ports not listed: lsof could not be run: {e}"))?;
    // lsof exits 1 also when nothing listens; a refusal, as in a sandbox, is told on stderr.
    let said = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !said.trim().is_empty() {
        return Err(format!("listening ports not listed: {}", said.trim().lines().next().unwrap_or_default()));
    }
    let (mut ports, mut v6) = (Ports::new(), false);
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(kind) = line.strip_prefix('t') {
            v6 = kind == "IPv6";
        }
        let Some((addr, port)) = line.strip_prefix('n').and_then(|n| n.rsplit_once(':')) else { continue };
        let any = if v6 { IpAddr::from(Ipv6Addr::UNSPECIFIED) } else { IpAddr::from(Ipv4Addr::UNSPECIFIED) };
        let addr = if addr == "*" { Some(any) } else { addr.trim_matches(['[', ']']).parse().ok() };
        if let (Some(a), Ok(p)) = (addr, port.parse()) {
            ports.entry(p).or_default().push(a);
        }
    }
    Ok(ports)
}

/// /proc/net/tcp and tcp6: state 0A is LISTEN; an address is 32-bit words in host byte order.
#[cfg(target_os = "linux")]
fn listening() -> Result<Ports, String> {
    let v4 = std::fs::read_to_string("/proc/net/tcp").map_err(|e| format!("listening ports not listed: /proc/net/tcp: {e}"))?;
    let v6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    let mut ports = Ports::new();
    for line in v4.lines().chain(v6.lines()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(&"0A")) = (fields.get(1), fields.get(3)) else { continue };
        let Some((addr, port)) = local.split_once(':') else { continue };
        let bytes: Vec<u8> = addr
            .as_bytes()
            .chunks(8)
            .filter_map(|w| u32::from_str_radix(std::str::from_utf8(w).ok()?, 16).ok())
            .flat_map(u32::to_ne_bytes)
            .collect();
        let ip = match bytes.len() {
            4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
            _ => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        };
        if let (Some(ip), Ok(p)) = (ip, u16::from_str_radix(port, 16)) {
            ports.entry(p).or_default().push(ip);
        }
    }
    Ok(ports)
}

/// Where to reach a port bound to `addrs`, and whether that listener is bound beyond loopback:
/// loopback for a wildcard, else the address itself; and whether it was a wildcard. Different programs can hold one port number
/// on different addresses, so each address is asked.
fn targets_of(port: u16, addrs: &[IpAddr]) -> BTreeMap<SocketAddr, (bool, bool)> {
    let mut out = BTreeMap::new();
    for bound in addrs {
        // An IPv4 address in IPv6 form (::ffff:127.0.0.1), as Java servers bind, is IPv4.
        let bound = bound.to_canonical();
        let usable = match bound {
            IpAddr::V4(v) if v.is_unspecified() => IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v) if v.is_unspecified() => IpAddr::from(Ipv6Addr::LOCALHOST),
            other => other,
        };
        let (network, every) = out.entry(SocketAddr::new(usable, port)).or_insert((false, false));
        *network |= !bound.is_loopback();
        *every |= bound.is_unspecified();
    }
    out
}

/// Every port that something on this machine listens on, as an address to reach it at.
pub fn ports_here() -> Result<Vec<SocketAddr>, String> {
    Ok(listening()?.iter().flat_map(|(port, addrs)| targets_of(*port, addrs).into_keys()).collect())
}

/// This machine's Docker sockets and listening ports, and the default ports of the known
/// services on each of `hosts`.
pub fn audit(home: &Path, hosts: &[String]) -> Result<Report, String> {
    // Where to connect, the address as shown, whether it is bound beyond loopback, and whether it
    // is bound to every address.
    let mut targets: Vec<(SocketAddr, String, Option<bool>, bool)> = Vec::new();
    for (port, addrs) in listening()? {
        targets.extend(targets_of(port, &addrs).into_iter().map(|(to, (network, every))| (to, to.to_string(), Some(network), every)));
    }
    for host in hosts {
        let addrs: Vec<SocketAddr> = (host.as_str(), 0).to_socket_addrs().map_err(|e| format!("--service-host {host}: {e}"))?.collect();
        let addr = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).ok_or(format!("--service-host {host}: no address"))?;
        targets.extend(DEFAULT_PORTS.iter().map(|p| (SocketAddr::new(addr.ip(), *p), format!("{host}:{p}"), None, false)));
    }
    targets.retain(|(to, ..)| to.port() != NEVER);

    let found = Mutex::new(Vec::new());
    each(targets.len(), WORKERS, |i| {
        let result = identify(targets[i].0);
        found.lock().unwrap_or_else(|e| e.into_inner()).push((i, result));
    });
    let mut found = found.into_inner().unwrap_or_else(|e| e.into_inner());
    found.sort_by_key(|(i, _)| *i);

    let mut report = Report { services: docker_sockets(home), unidentified: 0 };
    let mut unidentified = std::collections::BTreeSet::new();
    let mut listed = std::collections::BTreeSet::new();
    for (i, result) in found {
        let (to, shown, network, every) = &targets[i];
        match result {
            Some(Some((name, access))) => {
                // A server on every IPv4 and every IPv6 address is one row. Servers on addresses of
                // their own can be different ones, and accepting one must not accept another.
                if *every && !listed.insert((to.port(), name, access.as_str())) {
                    continue;
                }
                report.services.push(Service { name, path: format!("tcp://{shown}"), access, network: *network });
            }
            Some(None) => {
                unidentified.insert((to.port(), network.is_none().then_some(to.ip())));
            }
            None => {}
        }
    }
    report.unidentified = unidentified.len();
    Ok(report)
}
