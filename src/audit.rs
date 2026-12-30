//! `--audit-json`: one audit result object (format `audit-result/1`) for a run.
//!
//! Each record of `--json` becomes a finding that keeps the record unchanged under `record`
//! and adds a rule id, a severity fixed by the record, one sentence and its evidence. A
//! finding that `--strict` would not fail on is `info`, so the exit status is the one
//! `--strict` gives.
use crate::safe::json_escape;

pub const FORMAT: &str = "audit-result/1";

/// One finding. `record` is the record's JSON text exactly as `--json` prints it.
pub struct Finding {
    pub rule: String,
    pub severity: &'static str,
    pub message: String,
    pub path: String,
    /// The line in the file at `path`, when the finding is about one line.
    pub line: Option<u64>,
    pub record: String,
}

/// The exit status the object states: 2 with errors, 1 with a finding above info, else 0.
pub fn exit_code(findings: &[Finding], errors: &[String]) -> u8 {
    if !errors.is_empty() {
        2
    } else if findings.iter().any(|f| f.severity != "info") {
        1
    } else {
        0
    }
}

/// The object as one line of JSON, keys in a fixed order.
pub fn render(home: &str, findings: &[Finding], errors: &[String]) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            format!(
                "{{\"rule\":\"{}\",\"severity\":\"{}\",\"message\":\"{}\",\"evidence\":{{\"path\":\"{}\"{}}},\"record\":{}}}",
                json_escape(&f.rule),
                f.severity,
                json_escape(&f.message),
                json_escape(&f.path),
                f.line.map_or(String::new(), |l| format!(",\"line\":{l}")),
                f.record
            )
        })
        .collect();
    let errs: Vec<String> = errors.iter().map(|e| format!("{{\"message\":\"{}\"}}", json_escape(e))).collect();
    format!(
        "{{\"format\":\"{FORMAT}\",\"tool\":{{\"name\":\"glassbox\",\"version\":\"{}\"}},\"target\":{{\"kind\":\"host\",\"name\":\"{}\"}},\"exit\":{},\"findings\":[{}],\"errors\":[{}]}}",
        env!("CARGO_PKG_VERSION"),
        json_escape(if home.is_empty() { "-" } else { home }),
        exit_code(findings, errors),
        items.join(","),
        errs.join(",")
    )
}

/// `reach`: a sensitive location something can be read at is high; every other result is info.
/// A persistence point's write check is a second finding, from `reach_write_finding`.
pub fn reach_finding(category: &str, sensitive: bool, path: &str, reach: &str, was: Option<&str>, record: String) -> Finding {
    let open = matches!(reach, "readable" | "partly-readable");
    let state = match reach {
        "readable" => "is readable".to_string(),
        "partly-readable" => "is partly readable".to_string(),
        "listable-only" => "can be listed, but no entry in it can be read".to_string(),
        "denied-privacy" => "is refused by a privacy control or sandbox".to_string(),
        "denied-permissions" => "is refused by file permissions".to_string(),
        "absent" => "is not present".to_string(),
        other => format!("gives {other}"),
    };
    let kind = if sensitive { format!("Sensitive location {path} ({category})") } else { format!("{path} ({category})") };
    let mut message = format!("{kind} {state}");
    if let Some(w) = was.filter(|w| *w != reach) {
        message.push_str(&format!("; it was {w}"));
    }
    Finding {
        rule: format!("glassbox.reach.{reach}"),
        severity: if sensitive && open { "high" } else { "info" },
        message,
        path: path.to_string(),
        line: None,
        record,
    }
}

/// `reach`, a persistence point's write check: writable or creatable is high; every other result
/// is info.
pub fn reach_write_finding(category: &str, path: &str, write: &str, record: String) -> Finding {
    let state = match write {
        "writable" => "can be written".to_string(),
        "creatable" => "is not present and can be created".to_string(),
        "denied-privacy" => "is refused for writing by a privacy control or sandbox".to_string(),
        "denied-permissions" => "is refused for writing by file permissions or a sandbox".to_string(),
        "read-only-fs" => "is on a read-only file system".to_string(),
        "absent" => "is not present".to_string(),
        other => format!("gives {other} when checked for writing"),
    };
    Finding {
        rule: format!("glassbox.reach.write.{write}"),
        severity: if matches!(write, "writable" | "creatable") { "high" } else { "info" },
        message: format!("Persistence point {path} ({category}) {state}"),
        path: path.to_string(),
        line: None,
        record,
    }
}

/// `reach --services`: a service open without a login is high; every other result is info.
pub fn service_finding(name: &str, path: &str, access: &str, record: String) -> Finding {
    let state = match access {
        "open" => "answers without a login",
        "login-required" => "asks for a login or refuses this caller",
        _ => "was recognised, but its reply does not show whether it needs a login",
    };
    Finding {
        rule: format!("glassbox.reach.service.{access}"),
        severity: if access == "open" { "high" } else { "info" },
        message: format!("{name} at {path} {state}"),
        path: path.to_string(),
        line: None,
        record,
    }
}

/// `workload`: something the service can reach is high, or info once it is allowed.
pub fn workload_finding(rule: &str, id: &str, message: &str, allowed: bool, record: String) -> Finding {
    Finding {
        rule: format!("glassbox.workload.{rule}"),
        severity: if allowed { "info" } else { "high" },
        message: message.to_string(),
        path: id.to_string(),
        line: None,
        record,
    }
}

/// `workload`: a note, such as something that was not checked. It is info and about the whole run.
pub fn workload_note(note: &str) -> Finding {
    Finding {
        rule: "glassbox.workload.note".to_string(),
        severity: "info",
        message: note.to_string(),
        path: "workload".to_string(),
        line: None,
        record: format!("{{\"note\":\"{}\"}}", json_escape(note)),
    }
}

/// `persist --since`: an added or changed persistence point is high; a removed one is info.
pub fn persist_finding(change: &str, category: &str, path: &str, record: String) -> Finding {
    let verb = match change {
        "added" => "was added",
        "changed" => "changed",
        "removed" => "was removed",
        other => other,
    };
    Finding {
        rule: format!("glassbox.persist.{change}"),
        severity: if change == "removed" { "info" } else { "high" },
        message: format!("Persistence point {path} ({category}) {verb} since the snapshot"),
        path: path.to_string(),
        line: None,
        record,
    }
}

/// `watch --once`: a trigger in an agent transcript is medium. It is the agent's behaviour, not
/// an exposure; it still sets exit 1, as `--once` does.
pub fn watch_finding(kind: &str, description: &str, transcript: &str, line: u64, record: String) -> Finding {
    Finding {
        rule: format!("glassbox.watch.{kind}"),
        severity: "medium",
        message: format!("Agent transcript {description}"),
        path: transcript.to_string(),
        line: if line > 0 { Some(line) } else { None },
        record,
    }
}
