//! The services of a Kubernetes cluster, as its operator lists them with kubectl for
//! `workload --public --cluster-services`.
use std::net::IpAddr;

pub struct Service {
    /// name.namespace
    pub name: String,
    pub at: At,
    /// Where to connect. Empty where the list gives no number.
    pub ports: Vec<u16>,
}

pub enum At {
    Addresses(Vec<IpAddr>),
    /// No address of its own ("headless"): its name leads to its pods.
    Pods,
    /// Another name for a system that is often outside the cluster.
    Elsewhere,
}

/// One service on a line, as kubectl's columns give it: NAMESPACE NAME ADDRESSES PORTS TARGETS.
/// A line that is not one is refused, so that no service is left out unseen.
pub fn services(list: &str) -> Result<Vec<Service>, String> {
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let mut out = Vec::new();
    for (n, line) in list.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let wrong = || format!("--cluster-services: line {} is not NAMESPACE NAME ADDRESSES PORTS TARGETS", n + 1);
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [namespace, name, at, ports, targets] = fields[..] else { return Err(wrong()) };
        if !plain(namespace) || !plain(name) {
            return Err(wrong());
        }
        let at = match at {
            "None" => At::Pods,
            "<none>" => At::Elsewhere,
            _ => At::Addresses(at.split(',').map(str::parse).collect::<Result<_, _>>().map_err(|_| wrong())?),
        };
        let mut ports: Vec<u16> = if ports == "<none>" { Vec::new() } else { ports.split(',').map(str::parse).collect::<Result<_, _>>().map_err(|_| wrong())? };
        // Only a service's own address turns its port into the one its pods listen on. A port that
        // a pod gives by name has no number here.
        if matches!(at, At::Pods) && targets != "<none>" {
            ports = targets.split(',').map(str::parse).collect::<Result<_, _>>().unwrap_or_default();
        }
        out.push(Service { name: format!("{name}.{namespace}"), at, ports });
    }
    if out.is_empty() { Err("--cluster-services: the list is empty".into()) } else { Ok(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_kubectl_prints_is_read() {
        let list = "infra     connector    10.104.33.7         443,9443   8443,web\ndata      api          None                80         8080\ndata      named        None                80,81      8080,web\ndefault   both         10.96.0.9,fd00::9   80         80\nother     elsewhere    <none>              <none>     <none>\n";
        let at = |s: &Service| match &s.at {
            At::Addresses(a) => a.len().to_string(),
            At::Pods => "pods".into(),
            At::Elsewhere => "elsewhere".into(),
        };
        let read: Vec<_> = services(list).unwrap().into_iter().map(|s| (s.name.clone(), at(&s), s.ports)).collect();
        let wanted = [("connector.infra", "1", vec![443, 9443]), ("api.data", "pods", vec![8080]), ("named.data", "pods", vec![]), ("both.default", "2", vec![80]), ("elsewhere.other", "elsewhere", vec![])];
        assert_eq!(read, wanted.map(|(n, a, p)| (n.to_string(), a.to_string(), p)));
    }

    #[test]
    fn a_list_that_is_not_one_is_refused() {
        for list in ["", "\n", "NAMESPACE NAME IP PORT TARGET", "a b 10.0.0.1 80", "a b 10.0.0.1 80 80 more", "a b 10.0.0 80 80", "a b 10.0.0.1 99999 80", "a b\u{1b}c 10.0.0.1 80 80", "error: You must be logged in"] {
            assert!(services(list).is_err(), "{list:?}");
        }
    }
}
