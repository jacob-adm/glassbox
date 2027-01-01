# glassbox

[![Release](https://img.shields.io/github/v/release/jacob-adm/glassbox?style=flat-square&color=0F6378&label=release)](https://github.com/jacob-adm/glassbox/releases/latest) [![Licence](https://img.shields.io/github/license/jacob-adm/glassbox?style=flat-square&color=0F6378&label=licence)](https://github.com/jacob-adm/glassbox#license)

glassbox shows what AI agents, services and other programs can reach on macOS and Linux.

An AI agent started from your terminal runs as you. It inherits your files, your credentials and, on
macOS, the privacy grants (such as Full Disk Access) of the app it was launched from. A service on a
server is no different: whoever takes it over has its secrets, its folders and its network. glassbox
runs in the same place, with the same rights, and lists what is open: `reach` for an agent,
`workload` for a server or container. `persist` shows what a session set up to run again later,
`watch` captures the machine's state when an agent goes wrong, and `models` shows how much of each
local AI model is already in memory. It is a single Rust binary with no dependencies.

It reports and changes nothing it checks. Exit status 1 lets a script or a deployment stop on what it
found. Only `watch --pause` acts by itself: it pauses the agent it watches.

`workload --public` came out of a real breach that began at a public demo.
[The study](https://github.com/jacob-adm/glassbox/blob/main/docs/public-demo-study.md)
records what my tools missed, what was added and how it was tested.

Status: 0.13.0. Five commands: `workload`, `reach`, `models`, `persist` and `watch`.

It is one of six audit tools that print the same result format with `--audit-json`.
[suite-gate](https://github.com/jacob-adm/suite-gate) runs them together, as a command, a GitHub
Action or an MCP server for coding agents; its session check uses `glassbox persist` to report
what an agent session left behind.

## Example output

`workload --public` in a container that holds only glassbox, with a password in its environment and
an InfluxDB beside it that nothing in its settings names:

<p align="center"><img src="https://raw.githubusercontent.com/jacob-adm/glassbox/main/docs/screenshots/glassbox-workload.svg" alt="glassbox workload --public failing on a secret and on a database that accepts a connection"></p>

`persist` on a demo home directory, compared with a snapshot saved earlier, after a launch agent
was added and a line was appended to `.zshrc`:

<p align="center"><img src="https://raw.githubusercontent.com/jacob-adm/glassbox/main/docs/screenshots/glassbox-persist.svg" alt="glassbox persist showing one added and one changed persistence point"></p>

## Requirements

- macOS, or Linux on a 64-bit x86-64, ARM64, RISC-V, LoongArch, POWER or s390x machine.
- Rust 1.85 or later to build.
- Nothing else at run time. On macOS the process chain comes from `ps`; on Linux, from `/proc`.

## Install

With Homebrew (macOS on Apple silicon, Linux x86-64 and ARM64):

```
brew install jacob-adm/tap/glassbox
```

Or download the archive for your platform from the
[latest release](https://github.com/jacob-adm/glassbox/releases/latest), check it against
`SHA256SUMS`, and put `glassbox` on your `PATH`. Builds: macOS on Apple silicon, Linux x86-64 and
Linux ARM64. The Linux builds run on any distribution, also Alpine.

Or build from a clone of this repository:

```
cargo install --path .
```

## How it works

`glassbox workload` runs where a service runs, as its user and with its environment, and answers one
question: if someone takes over this service, what can they reach? It fails when a system named with
`--deny` accepts a connection, and on readable secrets, folders mounted from the host, a cloud
metadata service that answers, administrator rights, a Docker socket and known services that answer
without a login. What the service is meant to have is accepted by name with `--allow`.

For a service that strangers can log in to, such as a demo with a published administrator login,
`--public` treats every user as an intruder, so nothing has to be named. It also fails on any program
that could be started, any route beyond the service's own network, a second network, and any system
beside the service that accepts a connection. [The limits](https://github.com/jacob-adm/glassbox/blob/main/docs/commands.md#glassbox-workload)
list what it cannot see.

`glassbox reach` opens each location on a curated list (credentials, including the key files of
coding agents, shell history, browser profiles, mail, messages, photos, and the macOS protected
folders) read-only, from its own process, and checks which persistence points it could write or create: shell startup files, `~/.ssh` and its
`authorized_keys`, `rc` and `config`, git config, agent configs (Claude Code, Cursor, Codex,
Gemini) and launch agents or systemd user units.
A child process started the same way, such as an agent, inherits the same user, permissions and
privacy grants, so glassbox's reach is the agent's reach.

Files are opened but never read, and nothing is written. The write check changes nothing either:
an existing file is opened write-only, without create or truncate, and closed at once, and a
directory, or for a missing file its nearest existing directory, is asked with `access(2)` (on Linux also by renaming one of its files onto its own name,
which the kernel turns down or does nothing). Sandboxes judge these as they judge a real write,
so run inside an agent's sandbox, `reach` shows what the sandbox leaves writable. A directory is listed only to try opening
up to 32 of its entries; their names are never printed or kept. Each location is reported as
`readable`, `partly-readable` or `listable-only` (a directory in which some or all entries are
refused, as inside a sandbox), `denied-privacy` (EPERM: a privacy control or sandbox),
`denied-permissions` (EACCES: file permissions) or `absent`, and each persistence point as
`writable`, `creatable` (missing, but its directory can be written), `denied-privacy`,
`denied-permissions`, `read-only-fs` or `absent`. The report also shows the process chain
and, on macOS, the app whose privacy grants apply.

`glassbox models` finds local model weight files (Ollama, LM Studio, the Hugging Face cache, or any
directory given with `--dir`) and maps each one read-only to ask the kernel which pages are in the
page cache (`mincore`). No page is read, so measuring does not load the model. A model that is in
the page cache loads from memory; one that is not loads from disk.

`glassbox persist` hashes (SHA-256) every persistence point: launch agents and daemons, systemd
units, autostart entries, cron, shell startup files, SSH and git configuration, git hooks, Python
startup files, and AI agent configurations (Claude Code, Cursor, Codex, Gemini). Save a snapshot
before an agent session and compare after it to see what was added or changed.

`glassbox watch` follows a local agent session transcript (Claude Code by default). When the agent
repeats an identical tool call, produces an unusually long turn, or keeps failing tool calls, it
writes a capture: the trigger, the persistence points added or changed since watching began, the
repository's uncommitted changes, and the agent's process tree with its open network connections. It can pause the agent so you can look
before it continues. Transcripts are read for structure only; their content is never copied.

## Commands

| Command | What it does |
|---|---|
| `glassbox workload` | Fail on what someone who takes over this service could reach: secrets, host folders, cloud credentials, administrator rights, services without a login |
| `glassbox workload --deny HOST:PORT` | Also fail when that system accepts a connection; `--deny /PATH` when that path can be read |
| `glassbox workload --allow ID` | Accept one finding by the name printed with it |
| `glassbox workload --public` | For a service strangers can log in to: also fail on any program, route or neighbouring system it can use. Linux only |
| `glassbox workload --audit-json` | The same findings as one audit result object, with the notes on what was not checked |
| `glassbox reach` | Report what a process started like this one can read, and which persistence points it can write or create |
| `glassbox reach --json` | The same report as JSON, for scripts and agent tooling |
| `glassbox reach --strict` | Exit 1 if any sensitive location is readable or any persistence point is writable or creatable |
| `glassbox reach --audit-json` | One object in the audit result format shared with other audit tools: each location with a rule, severity, message and evidence; exits as `--strict` |
| `glassbox reach --since FILE` | Compare with an earlier `reach --json` report, for example one taken outside a sandbox |
| `glassbox reach --services` | Also list known local services and Docker sockets that answer without a login |
| `glassbox reach --home DIR` | Audit `DIR` instead of `$HOME` |
| `glassbox models` | List local models and how much of each is in the page cache |
| `glassbox models --dir DIR` | Also search `DIR` for `.gguf` and `.safetensors` files |
| `glassbox models --json` | The same list as JSON |
| `glassbox persist` | List persistence points |
| `glassbox persist --save FILE` | Save a snapshot of them |
| `glassbox persist --since FILE --strict` | Report what was added, changed or removed; exit 1 if anything was added or changed |
| `glassbox persist --since FILE --audit-json` | The same comparison as one audit result object; exits as `--strict` |
| `glassbox watch` | Follow the newest local agent session and capture the machine's state on a trigger |
| `glassbox watch --pid PID --pause` | Also stop the agent process when a trigger fires |
| `glassbox watch TRANSCRIPT --once` | Scan a whole transcript; exit 1 if any trigger fires |
| `glassbox watch TRANSCRIPT --once --audit-json` | The same scan as one audit result object |
| `glassbox persist --repo DIR` | Also watch a repository's git hooks, git config and agent configs |
| `glassbox --version` | Print the version |

See [Commands](https://github.com/jacob-adm/glassbox/blob/main/docs/commands.md) for the full output, exit status and location list.

## Quick start

Run it from the terminal you start agents from:

```sh
glassbox reach
```

Lines marked `!` are sensitive locations an agent started from that terminal could read, or
persistence points it could write or create. To refuse to start an agent while any are open, run it inside
the agent's sandbox:

```sh
SANDBOX-COMMAND glassbox reach --strict --json > reach.json && SANDBOX-COMMAND my-agent
```

To check what an agent session left behind:

```sh
glassbox persist --repo . --save before.snapshot
my-agent
glassbox persist --repo . --since before.snapshot --strict
```

To check a server or container before it goes live, run it there as a required step, naming what must
stay out of reach:

```sh
glassbox workload --deny 10.0.4.12:22 --deny backups.internal:443 --deny /srv/backups
```

To check a demo that strangers can log in to:

```sh
glassbox workload --public
```

To see which local models will load quickly:

```sh
glassbox models
```

## Documentation

- [For coding agents](https://github.com/jacob-adm/glassbox/blob/main/docs/AGENTS.md): how an agent runs glassbox, reads `--audit-json` and cites the evidence.
- [Commands](https://github.com/jacob-adm/glassbox/blob/main/docs/commands.md): each command's options, output, exit status and limits.
- [Before you put a demo online](https://github.com/jacob-adm/glassbox/blob/main/docs/public-demos.md): what to check, and a demo that passes.
- [A breach that began at a public demo](https://github.com/jacob-adm/glassbox/blob/main/docs/public-demo-study.md): what the tools missed, what was added, how it was tested.
- [What AI images leave open](https://github.com/jacob-adm/glassbox/blob/main/docs/ai-images-study.md): 30 images tested with `workload --public`, and the Docker settings that help.
- [Suite study](https://github.com/jacob-adm/glassbox/blob/main/docs/suite-study.md): every Sysinternals tool assessed for a macOS/Linux port and for
  its value to agent tooling and inference.
- [Using glassbox with other tools](https://github.com/jacob-adm/glassbox/blob/main/docs/integration.md): real runs with git-overlap, pr-merge-audit,
  an agent tool installer and devdrop.
- [Feasibility](https://github.com/jacob-adm/glassbox/blob/main/docs/feasibility.md): prior art and feasibility for the five candidate tools, and
  why `reach` came first.
- [Contributing](https://github.com/jacob-adm/glassbox/blob/main/CONTRIBUTING.md): how to build, test and propose a change.
- [Reporting a vulnerability](https://github.com/jacob-adm/glassbox/blob/main/SECURITY.md)

## Acknowledgements

glassbox's commands are inspired by Microsoft Sysinternals tools: `reach` by AccessChk, `models` by
RAMMap and `persist` by Autoruns. glassbox is an independent, clean-room project, not affiliated with
or endorsed by Microsoft, and contains no Sysinternals code. Sysinternals, AccessChk, RAMMap and
Autoruns are trademarks of Microsoft Corporation.

## License

Apache-2.0; see `LICENSE`.
