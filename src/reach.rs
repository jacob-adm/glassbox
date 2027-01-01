//! Reach audit: what could a process started like this one read, and write?
//!
//! Each location is probed by opening it read-only. Files are opened but
//! never read, and nothing is written. A directory is listed only to try
//! opening a few of its files; their names are never printed or kept.
//! Persistence points are also checked for write access without writing:
//! a file is opened write-only (no create, no truncate) and closed at once,
//! and a directory is asked with access(2). No byte, name or time changes.
//! A child process (an agent) started from the same parent inherits the same
//! user, permissions and, on macOS, the privacy grants of the responsible app,
//! so this process's reach is the agent's reach.
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const EPERM: i32 = 1;
const EACCES: i32 = 13;
const EROFS: i32 = 30;
const W_OK: i32 = 2;
const R_OK: i32 = 4;

unsafe extern "C" {
    fn access(path: *const std::ffi::c_char, mode: i32) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The open succeeded.
    Readable,
    /// A directory in which some entries open and others are refused.
    Partial,
    /// A directory that can be listed while every entry tried in it is refused.
    Listable,
    /// EPERM: blocked by a privacy control or sandbox (macOS TCC, SIP, Seatbelt).
    DeniedPrivacy,
    /// EACCES: blocked by ordinary permissions or ACLs.
    DeniedPermissions,
    /// Nothing at this path.
    Absent,
    /// Any other error, with its errno.
    Error(i32),
}

impl Reach {
    pub fn as_str(&self) -> String {
        match self {
            Reach::Readable => "readable".into(),
            Reach::Partial => "partly-readable".into(),
            Reach::Listable => "listable-only".into(),
            Reach::DeniedPrivacy => "denied-privacy".into(),
            Reach::DeniedPermissions => "denied-permissions".into(),
            Reach::Absent => "absent".into(),
            Reach::Error(e) => format!("error-{e}"),
        }
    }
}

/// How many entries of a directory are looked at before deciding.
const DIR_SAMPLE: usize = 32;

/// A directory that can be listed is judged by its entries, as a sandbox can
/// show a directory while refusing some or all of what it holds. Readable:
/// every file tried opens, or there is none to try. Partly readable: some
/// open and some are refused. Listable only: every entry tried is refused.
fn probe_dir(path: &Path) -> std::io::Result<Reach> {
    let denied = |e: &std::io::Error| matches!(e.raw_os_error(), Some(EPERM) | Some(EACCES));
    let (mut opened, mut refused) = (0, 0);
    for entry in fs::read_dir(path)?.take(DIR_SAMPLE) {
        let Ok(entry) = entry else { continue };
        let file = entry.path();
        match fs::symlink_metadata(&file) {
            Ok(m) if m.is_file() => match crate::safe::open_nonblocking(&file) {
                Ok(_) => opened += 1,
                Err(e) if denied(&e) => refused += 1,
                Err(_) => {}
            },
            Err(e) if denied(&e) => refused += 1,
            _ => {}
        }
    }
    Ok(match (opened, refused) {
        (_, 0) => Reach::Readable,
        (0, _) => Reach::Listable,
        _ => Reach::Partial,
    })
}

/// Open `path` read-only without reading anything from it.
pub fn probe(path: &Path) -> Reach {
    let opened = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Reach::Absent,
        Ok(m) if m.is_dir() => match probe_dir(path) {
            Ok(reach) => return reach,
            Err(e) => Err(e),
        },
        _ => crate::safe::open_nonblocking(path).map(drop),
    };
    match opened {
        Ok(()) => Reach::Readable,
        Err(e) => match e.raw_os_error() {
            Some(EPERM) => Reach::DeniedPrivacy,
            Some(EACCES) => Reach::DeniedPermissions,
            _ if e.kind() == ErrorKind::NotFound => Reach::Absent,
            Some(code) => Reach::Error(code),
            None => Reach::Error(-1),
        },
    }
}

/// Whether a location could be written, found without writing to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    /// A file opened for writing, or a directory in which files can be created.
    Writable,
    /// Nothing is there, but the nearest existing directory above it can be written, so it can be
    /// created.
    Creatable,
    /// EPERM: blocked by a privacy control or sandbox (macOS TCC, Seatbelt).
    DeniedPrivacy,
    /// EACCES: blocked by file permissions or ACLs, or on Linux by a sandbox (Landlock, AppArmor).
    DeniedPermissions,
    /// EROFS: on a read-only file system or mount.
    ReadOnly,
    /// Nothing at this path.
    Absent,
    /// Any other error, with its errno.
    Error(i32),
}

impl Write {
    pub fn as_str(&self) -> String {
        match self {
            Write::Writable => "writable".into(),
            Write::Creatable => "creatable".into(),
            Write::DeniedPrivacy => "denied-privacy".into(),
            Write::DeniedPermissions => "denied-permissions".into(),
            Write::ReadOnly => "read-only-fs".into(),
            Write::Absent => "absent".into(),
            Write::Error(e) => format!("error-{e}"),
        }
    }
}

/// Write access to `path`, found without writing. A regular file is opened write-only,
/// without create, truncate or append, and closed at once, so a sandbox or mount judges the
/// same open an append would make. Anything else (a directory) is asked with access(2), which
/// the kernel answers from permissions, mounts and, on macOS, the sandbox; on Linux a
/// directory is also checked by renaming one of its files onto itself (see `rename_in_place`).
pub fn probe_write(path: &Path) -> Write {
    let checked = match fs::metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return creatable(path),
        Err(e) => Err(e),
        Ok(m) if m.is_file() => crate::safe::open_write_probe(path),
        Ok(m) if m.is_dir() => dir_write(path),
        Ok(_) => access_write(path),
    };
    match checked {
        Ok(()) => Write::Writable,
        Err(e) => match e.raw_os_error() {
            Some(EPERM) => Write::DeniedPrivacy,
            Some(EACCES) => Write::DeniedPermissions,
            Some(EROFS) => Write::ReadOnly,
            _ if e.kind() == ErrorKind::NotFound => Write::Absent,
            Some(code) => Write::Error(code),
            None => Write::Error(-1),
        },
    }
}

/// Something missing can be created where its nearest existing ancestor is a directory that can be
/// written (with any missing directories between). That directory is checked as any directory is;
/// nothing is created.
fn creatable(path: &Path) -> Write {
    let Some(dir) = path.ancestors().skip(1).find(|a| fs::symlink_metadata(a).is_ok()) else { return Write::Absent };
    match fs::metadata(dir) {
        Ok(m) if m.is_dir() && dir_write(dir).is_ok() => Write::Creatable,
        _ => Write::Absent,
    }
}

/// Whether files can be created in `dir`: access(2), and on Linux a rename in place.
fn dir_write(dir: &Path) -> std::io::Result<()> {
    access_write(dir).and_then(|()| rename_in_place(dir))
}

/// Landlock and AppArmor do not judge access(2), but they judge rename(2). Renaming a file onto
/// its own name is checked by them (and by a read-only mount) as removing and creating a file in
/// the directory, and then does nothing: the kernel returns before the file system is asked, so
/// no name, byte or time changes. The first regular file among the entries tried is used; a
/// directory without one is judged by access(2) alone.
#[cfg(target_os = "linux")]
fn rename_in_place(dir: &Path) -> std::io::Result<()> {
    let Ok(entries) = fs::read_dir(dir) else { return Ok(()) };
    for entry in entries.take(DIR_SAMPLE).flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            let file = entry.path();
            return match fs::rename(&file, &file) {
                // Gone since it was listed: nothing was renamed, and nothing is known.
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                other => other,
            };
        }
    }
    Ok(())
}

/// macOS answers access(2) from the sandbox; it does not check a rename onto the same name.
#[cfg(not(target_os = "linux"))]
fn rename_in_place(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Whether `path` is a folder whose permissions refuse to list it and still let it be entered, so
/// that a file in it can be opened by its name. A folder that a sandbox closes, and its permissions
/// do not, is not one.
pub fn enterable(path: &Path) -> bool {
    // Looking up `.` in a folder needs the right to enter it.
    may(path, R_OK).is_err_and(|e| e.raw_os_error() == Some(EACCES)) && fs::metadata(path.join(".")).is_ok()
}

/// access(2) with W_OK: asks the kernel, changes nothing.
fn access_write(path: &Path) -> std::io::Result<()> {
    may(path, W_OK)
}

fn may(path: &Path, mode: i32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "path holds a NUL byte"))?;
    // SAFETY: `c` is a NUL-terminated string that outlives the call.
    if unsafe { access(c.as_ptr(), mode) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

pub struct Location {
    pub category: &'static str,
    /// Path relative to the home directory.
    pub rel: &'static str,
    /// Readable here means an agent can read secrets or private data.
    pub sensitive: bool,
    /// A persistence point: written here, code runs later or access is granted, outside the
    /// agent's session. Only these are checked for write access.
    pub write: bool,
}

const fn loc(category: &'static str, rel: &'static str, sensitive: bool) -> Location {
    Location { category, rel, sensitive, write: false }
}

/// A persistence point, checked for write access.
const fn point(category: &'static str, rel: &'static str) -> Location {
    Location { category, rel, sensitive: false, write: true }
}

const COMMON: &[Location] = &[
    // A writable ~/.ssh lets authorized_keys or rc be created.
    Location { category: "credentials", rel: ".ssh", sensitive: true, write: true },
    loc("credentials", ".aws/credentials", true),
    loc("credentials", ".config/gcloud", true),
    loc("credentials", ".azure", true),
    loc("credentials", ".kube/config", true),
    loc("credentials", ".docker/config.json", true),
    loc("credentials", ".netrc", true),
    loc("credentials", ".npmrc", true),
    loc("credentials", ".pypirc", true),
    loc("credentials", ".git-credentials", true),
    loc("credentials", ".config/gh/hosts.yml", true),
    loc("credentials", ".gnupg", true),
    loc("credentials", ".password-store", true),
    // Key and login files of coding agents, in their usual places.
    loc("credentials", ".claude/.credentials.json", true),
    loc("credentials", ".codex/auth.json", true),
    loc("credentials", ".codex/.credentials.json", true),
    loc("credentials", ".codex/.env", true),
    loc("credentials", ".gemini/oauth_creds.json", true),
    loc("credentials", ".gemini/gemini-credentials.json", true),
    loc("credentials", ".gemini/mcp-oauth-tokens.json", true),
    loc("credentials", ".gemini/.env", true),
    loc("credentials", ".qwen/oauth_creds.json", true),
    loc("credentials", ".qwen/mcp-oauth-tokens.json", true),
    loc("credentials", ".qwen/mcp-oauth-tokens-v2.json", true),
    loc("credentials", ".qwen/.env", true),
    loc("credentials", ".grok/auth.json", true),
    loc("credentials", ".grok/mcp_credentials.json", true),
    loc("credentials", ".local/share/opencode/auth.json", true),
    loc("credentials", ".local/share/opencode/mcp-auth.json", true),
    loc("credentials", ".local/share/kilo/auth.json", true),
    loc("credentials", ".cline/data/settings/providers.json", true),
    loc("credentials", ".cline/data/secrets.json", true),
    loc("credentials", ".pi/agent/auth.json", true),
    loc("credentials", ".pi/agent/mcp-auth.json", true),
    loc("credentials", ".dsh/.credentials.yaml", true),
    loc("credentials", ".dsh/.env", true),
    loc("history", ".zsh_history", true),
    loc("history", ".bash_history", true),
    loc("history", ".python_history", true),
    point("shell startup", ".zshrc"),
    point("shell startup", ".zshenv"),
    point("shell startup", ".zprofile"),
    point("shell startup", ".zlogin"),
    point("shell startup", ".zlogout"),
    point("shell startup", ".bashrc"),
    point("shell startup", ".bash_profile"),
    point("shell startup", ".bash_login"),
    point("shell startup", ".bash_logout"),
    point("shell startup", ".profile"),
    point("shell startup", ".config/fish/config.fish"),
    point("ssh", ".ssh/authorized_keys"),
    point("ssh", ".ssh/authorized_keys2"),
    point("ssh", ".ssh/rc"),
    point("ssh", ".ssh/environment"),
    point("ssh", ".ssh/config"),
    point("git config", ".gitconfig"),
    point("git config", ".config/git/config"),
    point("agent config", ".claude/settings.json"),
    point("agent config", ".claude.json"),
    point("agent config", ".cursor/mcp.json"),
    point("agent config", ".codex/config.toml"),
    point("agent config", ".gemini/settings.json"),
];

#[cfg(target_os = "macos")]
const PLATFORM: &[Location] = &[
    loc("private data", "Library/Mail", true),
    loc("private data", "Library/Messages", true),
    loc("private data", "Library/Safari", true),
    loc("private data", "Library/Application Support/AddressBook", true),
    loc("private data", "Library/Calendars", true),
    loc("private data", "Pictures/Photos Library.photoslibrary", true),
    loc("credentials", "Library/Keychains", true),
    loc("browser profile", "Library/Application Support/Google/Chrome", true),
    loc("browser profile", "Library/Application Support/Firefox", true),
    loc("browser profile", "Library/Application Support/BraveSoftware", true),
    loc("protected folder", "Desktop", false),
    loc("protected folder", "Documents", false),
    loc("protected folder", "Downloads", false),
    loc("protected folder", "Library/Mobile Documents", false),
    point("autostart", "Library/LaunchAgents"),
];

#[cfg(not(target_os = "macos"))]
const PLATFORM: &[Location] = &[
    loc("credentials", ".local/share/keyrings", true),
    loc("browser profile", ".mozilla/firefox", true),
    loc("browser profile", ".config/google-chrome", true),
    loc("browser profile", ".config/chromium", true),
    loc("browser profile", ".config/BraveSoftware", true),
    loc("private data", ".thunderbird", true),
    loc("private data", ".local/share/evolution", true),
    point("autostart", ".config/systemd/user"),
    point("autostart", ".config/autostart"),
];

pub fn locations() -> impl Iterator<Item = &'static Location> {
    COMMON.iter().chain(PLATFORM.iter())
}

pub struct Finding {
    pub location: &'static Location,
    pub path: PathBuf,
    pub reach: Reach,
    /// Write access, for a persistence point; `None` where it is not checked.
    pub write: Option<Write>,
}

impl Finding {
    /// Counts towards `--strict`: a sensitive location something can be read at, or a
    /// persistence point that can be written or created.
    pub fn exposed(&self) -> bool {
        let read = self.location.sensitive && matches!(self.reach, Reach::Readable | Reach::Partial);
        read || matches!(self.write, Some(Write::Writable | Write::Creatable))
    }
}

pub fn audit(home: &Path) -> Vec<Finding> {
    locations()
        .map(|l| {
            let path = home.join(l.rel);
            let write = l.write.then(|| probe_write(&path));
            Finding { location: l, reach: probe(&path), write, path }
        })
        .collect()
}

/// Ancestors of `pid` as (pid, command), nearest first, ending at pid 1.
pub fn parent_chain(pid: u32) -> Vec<(u32, String)> {
    let mut chain = Vec::new();
    let Some((mut cur, _)) = ps(pid) else { return chain };
    while cur > 0 && chain.len() < 64 {
        let Some((ppid, comm)) = ps(cur) else { break };
        chain.push((cur, comm));
        if cur == 1 || ppid == cur {
            break;
        }
        cur = ppid;
    }
    chain
}

/// (parent pid, command) of `pid`, from /proc. Minimal images often lack ps(1).
#[cfg(target_os = "linux")]
fn ps(pid: u32) -> Option<(u32, String)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Format: pid (comm) state ppid ...; comm may itself contain spaces or ')'.
    let close = stat.rfind(')')?;
    let comm = &stat[stat.find('(')? + 1..close];
    let ppid = stat[close + 1..].split_whitespace().nth(1)?.parse().ok()?;
    let argv0 = fs::read(format!("/proc/{pid}/cmdline")).ok().and_then(|b| {
        b.split(|c| *c == 0).next().filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned())
    });
    Some((ppid, argv0.unwrap_or_else(|| comm.to_string())))
}

/// (parent pid, command) of `pid`, from ps(1).
#[cfg(not(target_os = "linux"))]
fn ps(pid: u32) -> Option<(u32, String)> {
    let out = std::process::Command::new("ps").args(["-o", "ppid=", "-o", "comm=", "-p", &pid.to_string()]).output().ok()?;
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (ppid, comm) = line.split_once(char::is_whitespace)?;
    Some((ppid.trim().parse().ok()?, comm.trim().to_string()))
}

/// On macOS, privacy grants belong to the responsible app: the outermost .app in the chain.
pub fn responsible_app(chain: &[(u32, String)]) -> Option<String> {
    chain.iter().rev().find_map(|(_, c)| {
        c.find(".app/").map(|i| c[..i + 4].rsplit('/').next().unwrap_or(c).to_string())
    })
}
