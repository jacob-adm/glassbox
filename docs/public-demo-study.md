# A breach that began at a public demo

On 8 December 2026 the Apache Software Foundation identified unauthorized access to its systems and
traced it to a public demo. I checked whether my tools would have reported that path. None did. This
page records what each one said, what I added to glassbox because of it, how the addition was tested,
and which mistakes the testing found.

To check a demo of your own, start with [Before you put a demo online](public-demos.md).

## What Apache published

The [notice of 21 December](https://infra.apache.org/blog/security-notice-2026.html) says that:

- the way in was a public demo of Apache Syncope, which gave administrator credentials for testing
- a component that Syncope includes by default let an administrator run commands on the server
  (CVE-2026-149407, addressed in 4.1.5 and 4.2.0)
- the access included some internal systems, and backups and credentials stored there
- no project's source code or releases are believed to be affected

It does not say how the intruder got from the demo to the internal systems. That step is the one this
study is about, and it stays unknown.

## What the tools said before

Measured on 30 December 2026, before anything was changed.

| Tool | Run on | Result |
|---|---|---|
| trust-path 0.15.0 | The 21 workflows of Syncope 4.1.4 | Nothing. The path did not run through a workflow |
| git-surface 0.9.0 | A changed dependency, and a changed compose file | Reported as `deps` and `exec`, and a changed comment in the compose file the same way. It says that the file matters, not what the change opens |
| release-drift | | Does not apply. It reads PyPI and npm releases, and Syncope is a Java project |
| glassbox 0.11.0 | | No check of what a service can connect to |

Three of the four read repositories or releases. The path that Apache describes ran through a running
server, which none of them looks at. trust-path, git-surface and release-drift are unchanged.

## What was added

All of it is in glassbox, the one tool that runs on the machine itself.

| Command | Question it answers |
|---|---|
| `glassbox workload` | If someone takes over this service, what can they reach? |
| `glassbox workload --public` | The same for a service that strangers can log in to. Nothing has to be named: whatever it can start or connect to fails until it is allowed |
| `glassbox reach --services` | Which services on this machine answer without a login? |

The first version of `workload` failed only on systems that were named as off limits. That would have
needed someone to know, and to name, what the demo could reach. `--public` was added for that reason,
and so was its rule on routes: a demo with any way out of its own network fails, wherever the way leads.

## How it was tested

Nothing in the tests is a mock. Each case takes a sealed service that passes, opens one hole in it, and
requires glassbox to fail and to name that hole.

| Check | Where | Result |
|---|---|---|
| `ci/containers.sh` | Real containers, arm64 | 54 of 54 |
| `ci/containers.sh` | The same on a GitHub-hosted x86-64 server, fewer images | 51 of 51 |
| `ci/kubernetes.sh` | A real cluster with Calico, and one with kindnet, in both places | 15 of 15 on each |
| `ci/cloud.sh` | The same GitHub server, which is a cloud machine | The credentials address was found, and no longer found once a firewall rule blocked it |
| Load | A steady server beside the service, 12 checks at once, three times | Found by 36 of 36 |

The exploit itself was not run, and neither was the vulnerable Syncope version. The tests cover what an
intruder can reach once they are in, not how they got in.

## What the testing corrected

Before the feature was merged, seven reviews were done by separate AI agents that had not written the
code. Six of them found 33 problems. The seventh found none. All 33 are fixed, and most were false passes:
the check said PASS where it should not have. These say the most about how such a check goes wrong:

| It passed because | Now |
|---|---|
| **The network was busy.** Trying every address at once overflowed the kernel's table of neighbours, which then dropped connections that would have opened. With 12 checks at once, an open server was found by 11 of 36 | Machines are found first, a few at a time, and an address counts as empty only when the kernel says so: 36 of 36 |
| **The port was uncommon.** It tried 21 ports, and an InfluxDB beside a Grafana demo was on another | Every port is tried on up to 32 machines that answer |
| **A limit was reached.** With few open files allowed, addresses that were never tried counted as closed | Fewer connections at a time, and an error where one cannot be tried |
| **The database was on the same machine,** and no setting named it | Every port that listens on the machine is reported |
| **The route was direct.** A tunnel's route has no gateway, so it was taken for the service's own network | Any route wider than the network of its own address counts as a way out |
| **The socket was somewhere else.** A Docker socket mounted at an unusual path was skipped | Sockets are tried wherever they are mounted |

Real systems showed what stand-ins had not:

- **Kubernetes gives every pod a `/dev/shm` in which programs can be started.** glassbox reported it in a
  pod I had taken for sealed. A program copied there without glassbox did start.
- **Where DNS is blocked, as it should be in a sealed pod, the check hung.** It now gives up on names
  after 6 seconds.
- **A network policy can let connections through.** On kindnet a pod's first connections passed until the
  policy took effect, and later ones now and then while many pods connected at once. My first two
  explanations, that kindnet always allows them and that its policy only starts late, were wrong. nc, in
  the same pods and without glassbox, saw blocked addresses let connections through again.
- **On GitHub's server, ordinary containers reached the cloud's credentials address.** My test expected
  them to pass. The finding was right and the test was wrong.
- **The check itself could crash.** This came out only after the feature was merged, when 2 of the 51
  container cases on GitHub's server ended in a segmentation fault. It let go of threads that had already
  ended, which [glibc does not always survive](https://sourceware.org/bugzilla/show_bug.cgi?id=19951). Under
  stress on x86-64 the old code crashed in 4 of 720 runs, and the corrected code in none. It no longer
  makes the call that crashed.

## What this does not show

- **That it would have stopped this breach.** How the demo was set up has not been published. What the
  tests support is narrower: a demo from which programs can be started, or internal systems reached,
  does not pass.
- **That a passing service is safe.** glassbox does not look for flaws in the service, or for ways out of a
  container through the kernel.
- **AWS, Google Cloud or a managed Kubernetes cluster.** It was not run on any of them.
- **That it is the only tool for this.** I compared the login check of `reach --services` with nmap 7.98,
  which showed for 2 of 9 local services whether they needed a login. I have not compared it with Nuclei,
  or `workload` with any other tool.

The [limits of `workload`](commands.md#glassbox-workload) are listed with the command.

## Run it again

```sh
cargo build --release --locked    # on Linux, with RUSTFLAGS="-C target-feature=+crt-static"
ci/containers.sh target/release/glassbox
ci/kubernetes.sh target/release/glassbox calico
ci/kubernetes.sh target/release/glassbox kindnet
ci/cloud.sh target/release/glassbox    # on a cloud server; changes its firewall for a few seconds
```

They need Docker, and the cluster runs need kind and kubectl. Each removes what it creates. All of them
run on every change, and the results are public under
[Actions](https://github.com/jacob-adm/glassbox/actions/workflows/test.yml).

## Sources

1. Apache Infrastructure, security notice, 21 December 2026:
   https://infra.apache.org/blog/security-notice-2026.html
2. The Hacker News, report of 30 December 2026:
   https://thehackernews.com/2026/12/apache-software-foundation-breached-via.html
