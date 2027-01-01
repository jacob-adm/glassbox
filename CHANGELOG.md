# Changelog

## 0.13.0 - 2027-01-01

- `reach` and `workload` also check the key and login files of ten coding agents: Claude Code, Codex, Gemini
  CLI, Qwen Code, Grok Build, OpenCode, Kilo Code, Cline, Pi and DeepSeek Harness, and where six of them keep
  logins for MCP servers. Where one of these files can be read, `workload` and `reach --strict` fail, so they
  can fail where 0.12.2 passed. `workload --allow PATH` accepts a file that is meant to be there.
- `reach --since` with a report from an older version counts places that version did not check apart, not as
  newly readable.
- `workload --public --cluster-services FILE` tries each service of a Kubernetes cluster that kubectl lists,
  also on other nodes and in other namespaces, and names those that a pod can reach. Without the list a note in
  a pod says that they were not looked for.
- The Mac binary is tested and built on macOS 26. The oldest macOS it names is still 11.0.

## 0.12.2 - 2026-12-30

`workload` passed in these cases and now fails. Run it again where 0.12.0 passed.

- A disk that can be read or written directly, as with `docker run --device /dev/sda`. In a privileged
  container this fails beside `admin`.
- A container that sees processes outside it, as with `--pid host`. `--allow processes` accepts it, also
  for a pod whose containers share their processes. So does one that shares another container's,
  as with `--pid container:NAME`, also where the host's control groups are shown.
- A host folder or socket mounted under `/dev`, and with `--public` a volume there; and the host's own
  `/dev/shm`, as with `--ipc host`.
- More secrets: names whose last word is `PASS`, or that end in `MASTER_KEY` or `SIGNING_KEY`, also with a
  weak value; a `*_KEY` with a random value; tokens of known services, private keys and webhook addresses
  under any name; Azure and Redis connection strings; tokens in a URL; passwords in JSON. The address of
  a secret at AWS (`arn:aws:...`) is no longer reported.
- A second server of the same kind on the same port at another address. It was hidden behind the first, so
  accepting one with `--allow` accepted both. A server that listens on `127.0.0.1` and `::1` is now listed
  twice, also by `reach --services`, and needs an `--allow` for each.
- A `--deny` folder that can be entered but not listed: a file in it can be opened by its name.

Where an image holds many programs, `--public` names those such as `curl`, `ssh`, `apt` and `sudo` first.

Folders kept in memory and sockets:

- `workload` no longer reports what a service keeps in a writable folder in memory, such as `--tmpfs /data`, as a
  mounted secret. There only files whose path says secret are reported, such as `db-password`, `/vault/secrets/db`
  or `server.key`. In a read-only one, as Kubernetes mounts secrets, every readable file still is.
- A socket that a process of the container itself listens on is no longer called the host's.
  One that does not answer within a second no longer stops the check; it is reported.
- A secret beside more than 20 other files in a mounted folder in memory is found. Where a folder holds more than
  20 secrets, the ones that are not listed fail too.
- A writable folder in memory gets a note, as nothing says whether it is shared with the host.

There is no 0.12.1.

## 0.12.0 - 2026-12-30

- `workload` answers, for a server or container, what someone who takes over the service can reach. It
  fails on off-limits systems named with `--deny` that accept a connection, readable secrets, folders
  mounted from the host, a cloud metadata service, administrator rights, Docker sockets and known
  services without a login. `--allow ID` accepts one finding. `--public`, for a service strangers can
  log in to, also fails on any program it could start, any route beyond its own network, more than one network,
  volumes and any system
  beside the service that accepts a connection, without their being named. `--audit-json` includes the
  notes, such as those on what was not checked, as `info` findings.
- The Linux builds hold their C library, so one binary runs on any distribution, also Alpine.
- `reach --services` lists known local services (Phoenix, InfluxDB, RabbitMQ, Ollama, Grafana,
  Prometheus, Loki, Redis, MQTT) and Docker sockets that answer without a login. The result comes
  from one read-only request, not from an open port or a page that loads. `--service-host HOST` tries
  another machine. Without the option, `reach` opens no connection and reports as before.

## 0.11.0 - 2026-12-24

- Security: `watch` runs no command that a watched repository names. `git status` ran the
  `core.fsmonitor` and filter commands in its git config, its `post-index-change` hook, and, for a
  missing object of a partial clone, a command its remote names. The watched agent can write these. In
  `repos.txt` a submodule is listed when its commit changed, not for edits inside it.
- `persist` reports changes it missed: new content in a file it cannot read, also when the size and
  the modification time stay the same, and an entry added to a folder it cannot list.
- `persist` reads `core.hooksPath` as git does, so it watches the hooks folder that git uses. It
  missed a value written on the same line as `[core]`, and took one from a section such as
  `[core "x"]`.
- `persist --since --strict` can now exit 1 where 0.10.0 exited 0. A snapshot from 0.10.0 that holds
  a file glassbox could not read reports that file as `changed` once; take a new snapshot after the
  upgrade.

## 0.10.0 - 2026-12-22

- `persist` and `watch` report `.start` files in the user's Python `site-packages`. Python 3.15 and
  later run the entry points they name at every start.

## 0.9.0 - 2026-12-14

- `reach` checks write access at persistence points: shell startup files, `~/.ssh` and its
  `authorized_keys`, `authorized_keys2`, `rc`, `environment` and `config`, `~/.gitconfig` and
  `~/.config/git/config`, agent configs (`~/.claude/settings.json`, `~/.claude.json`,
  `~/.cursor/mcp.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`), and
  `~/Library/LaunchAgents` on macOS or `~/.config/systemd/user` and `~/.config/autostart` on
  Linux. Nothing is written: a file is opened write-only without create or truncate and closed at
  once; a directory is asked with `access(2)`, and on Linux also by renaming one of its files onto
  its own name, which Landlock and AppArmor judge and which then changes nothing. Results:
  `writable`, `creatable`, `denied-privacy`, `denied-permissions`, `read-only-fs`, `absent` or
  `error-N`. `creatable` is a missing persistence point whose nearest existing ancestor directory
  can be written, checked the same way as a directory, so nothing is created. Run
  inside a sandbox (sandbox-exec, Agent Safehouse or nono on macOS; Landlock or a read-only mount
  on Linux), the result matches what a real write there does.
- Changed exit status: `reach --strict` and `reach --audit-json` also exit 1 when a persistence
  point is `writable` or `creatable`. Outside a sandbox any writable home has one, so a `--strict`
  run that exited 0 can now exit 1. The new locations are listed in the text report, which has a
  header and a `WRITE` column (`-` where write access is not checked) and also lists missing
  persistence points that can be created; the summary line counts persistence points that are
  writable or creatable.
- `reach --json`: a persistence point's record has `write`, after `was` when there is one. Other
  records are unchanged.
- `reach --audit-json`: a persistence point gives a second finding after its read finding, with
  the same record: `glassbox.reach.write.RESULT`, `high` for `writable` and `creatable` and `info` otherwise. The
  object stays in format `audit-result/1`.

## 0.8.0 - 2026-12-06

- `persist` on Linux watches more locations that run code at boot, at login or on an event:
  the `/etc/rc*.d` directories, `/usr/local/lib/systemd/system`, the systemd generator
  directories and `/etc/systemd/user`, `/etc/anacrontab`, `/etc/ld.so.conf` and
  `/etc/ld.so.conf.d`, the system shell files (`/etc/profile`, `/etc/bash.bashrc`,
  `/etc/environment`, the `/etc/zsh*` files, `/etc/X11/Xsession.d`), `/etc/ssh/sshrc`, and the
  per-user `~/.bash_aliases`, `~/.xprofile`, `~/.xsessionrc`, `~/.pam_environment` and
  `~/.config/environment.d`.
- `persist` on Linux: new category `system hook` for `/etc/udev/rules.d`,
  `/etc/NetworkManager/dispatcher.d`, `/etc/update-motd.d`, `/etc/apt/apt.conf.d`,
  `/etc/dpkg/dpkg.cfg.d`, `/etc/logrotate.d`, `/etc/pam.d` and `/etc/modules-load.d`.
- A snapshot saved by an earlier version reports what is already in these locations as added.
  Save a new snapshot after upgrading.

## 0.7.2 - 2026-12-05

- `persist` on Linux: scripts in `/etc/init.d` (system service) and in `/etc/cron.hourly`,
  `/etc/cron.daily`, `/etc/cron.weekly` and `/etc/cron.monthly` (cron) are persistence points.
  They were not listed before. A snapshot saved by an earlier build reports them as added.

## 0.7.1 - 2026-11-28

- `persist`: git's sample hooks (`*.sample` in a hooks directory, as `git init` writes them)
  are no longer persistence points. Git never runs them, so a moved `core.hooksPath` no longer
  reports each of them as removed.

## 0.7.0 - 2026-11-27

- `watch --once --audit-json`: the transcript scan as one audit result object (`audit-result/1`).
  Each trigger is a `medium` finding, `glassbox.watch.loop`, `.spike` or `.failures`, with its
  transcript line as evidence and the trigger as `trigger.json` has it as the record; no
  transcript content is copied. The exit status is the one `--once` gives. Without `--once`,
  `--audit-json` is a usage error.

## 0.6.0 - 2026-11-26

- `reach --audit-json` and `persist --since --audit-json`: one JSON object in the audit result
  format (`audit-result/1`) shared with other audit tools. Each `--json` record becomes a finding
  with a rule id, a severity (`high` for exactly what `--strict` fails on, `info` otherwise), one
  sentence and the path as evidence, so the exit status is the one `--strict` gives. The object
  is printed on every run, also on a usage or input error. Default output, `--json` and
  `--strict` are unchanged.

## 0.5.1 - 2026-11-21

- `glassbox --version` prints the version and exits 0. It used to print the usage and exit 2.

## 0.5.0 - 2026-11-21

- `reach`: a directory is judged by its entries. Up to 32 are tried, and the directory is reported
  as `partly-readable` when some open and others are refused, or `listable-only` when all are
  refused. It used to be `readable` whenever the directory itself could be opened, which overstated
  what a sandbox leaves reachable. `--strict` counts `partly-readable` as readable. Entry names are
  never printed or kept.
- `reach --since FILE`: compares with an earlier `reach --json` report. Changed locations show what
  they were, and a last line counts what closed, what is still readable and what is newly readable.
  Meant for checking a sandbox: save a report outside it, compare inside it.
- `reach`: when the process list cannot be read, as inside a sandbox, the report says the process
  chain is not available instead of printing an empty heading.

## 0.4.0 - 2026-11-20

- `watch`: with `--pid`, each capture adds `connections.txt`, the open TCP and UDP connections
  of the agent's process tree when the capture was written. Read as the same user, with no extra
  privileges.

## 0.3.0 - 2026-11-20

- `persist` (macOS): watches login items and background services registered through the
  Service Management framework: launchd plists and login-item helpers inside app bundles in
  `/Applications` and `~/Applications`, and the Background Task Management database.

## 0.2.0 - 2026-11-19

- `watch`: follows a local agent session transcript (Claude Code JSON lines) and, when the agent
  repeats an identical tool call 4 times in a row, produces more than 16,000 output tokens in a turn,
  or fails 5 tool calls in a row, writes a capture with the trigger, the persistence points added or
  changed since watching began, uncommitted changes in `--repo` and the process tree under `--pid`.
  `--pause` stops the agent; `--once` scans a whole transcript. Thresholds are configurable.
  Transcript content is never copied into output or captures.

## 0.1.0 - 2026-11-19

First version. glassbox audits what AI agents and other local processes can access on macOS and
Linux, as a single Rust binary with no dependencies.

- `reach`: what a process started like this one can read, from a curated list of credentials,
  shell history, browser profiles, private data and macOS protected folders. Each location is
  opened read-only and never read; results distinguish privacy controls (EPERM) from file
  permissions (EACCES). Shows the process chain and, on macOS, the app whose privacy grants apply.
  `--strict` exits 1 when a sensitive location is readable.
- `models`: how many bytes of each local model (Ollama, LM Studio, the Hugging Face cache, `--dir`)
  are in the page cache, measured with `mincore` without loading the files.
- `persist`: SHA-256 snapshots of persistence points (launchd, systemd, cron, shell startup, SSH,
  git config and hooks, Python startup files, AI agent configurations) and a comparison that
  reports what was added, changed or removed. `--strict` exits 1 on added or changed points.
- `persist --repo` compares across clones and worktrees (labels are relative to the repository),
  follows linked worktrees and `core.hooksPath`, and watches agent instruction files (`CLAUDE.md`,
  `AGENTS.md`, `GEMINI.md`, Cursor and Copilot rules, Claude skills, agents and commands).
- Hardened against files planted by the audited agents: FIFOs, devices, sparse files, deeply nested
  or malformed JSON and terminal escape sequences cannot hang, crash, stall or mislead it.
- Tests run against real files, processes and the page cache on macOS and on Linux in Docker.
