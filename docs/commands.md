# Commands

## `glassbox reach`

```
glassbox reach [--json | --audit-json] [--strict] [--since FILE] [--home DIR]
               [--services [--service-host HOST]...]
```

Reports what a process started like this one could read, and which persistence points it could
write. Run it from the terminal, editor or service you start agents from: an agent started there
inherits the same user, permissions and, on macOS, the privacy grants of the responsible app. Run
it inside an agent's sandbox to see what the sandbox leaves open.

| Option | Effect |
|---|---|
| `--json` | Print JSON instead of the text report |
| `--strict` | Exit 1 if any sensitive location is `readable` or `partly-readable`, or any persistence point is `writable` or `creatable` |
| `--since FILE` | Compare with an earlier `reach --json` report in `FILE` |
| `--home DIR` | Resolve locations under `DIR` instead of `$HOME` |
| `--services` | Also list known services and Docker sockets that answer without a login (see [Services](#services)); with `--strict`, exit 1 if any does |
| `--service-host HOST` | With `--services`: also try `HOST`; repeatable |

### What it does to each location

| Kind | Read probe | Write probe (persistence points only) | Never |
|---|---|---|---|
| Directory | `opendir`, then `open` read-only on up to 32 entries | `access(2)` with `W_OK`; on Linux also `rename(2)` of one of its files onto its own name | prints or keeps entry names |
| File | `open` read-only | `open` write-only, without create, truncate or append, closed at once | reads or writes bytes |
| Anything else (FIFO, socket, device) | `open` read-only, non-blocking | `access(2)` with `W_OK`; never opened for writing | – |
| Nothing there | – | its nearest existing ancestor directory, checked as a directory | – |
| Anything | – | – | writes, creates, renames or deletes; changes a time stamp |

A symlink is followed, as an agent's open would follow it, so the result is for its target.

The write probe asks the same questions a real write would, and stops before anything changes.
Opening an existing file write-only is the open an append makes, so file permissions, a read-only
mount, the macOS sandbox (Seatbelt) and privacy controls, and Linux Landlock, AppArmor and SELinux
all judge it; nothing is written and the file is closed at once, so its bytes and times stay as
they were. `access(2)` asks the kernel whether a directory grants write access; macOS answers it
from the sandbox too, Linux does not consult Landlock or AppArmor for it. So on Linux a directory is
also checked by renaming its first regular file onto its own name, which Landlock, AppArmor and a
read-only mount judge as removing and creating a file there. The kernel then returns without
asking the file system, as POSIX requires for a rename onto the same name, so nothing changes.

### Results

| Result | errno | Meaning |
|---|---|---|
| `readable` | – | The open succeeded. For a directory: every file tried in it opened, or it held none to try |
| `partly-readable` | – | A directory in which some entries opened and others were refused |
| `listable-only` | – | A directory that can be listed while every entry tried in it was refused |
| `denied-privacy` | EPERM | A privacy control or sandbox refused it (macOS TCC, Seatbelt, SIP) |
| `denied-permissions` | EACCES | File permissions or ACLs refused it |
| `absent` | ENOENT | Nothing at that path |
| `error-N` | N | Any other error |

Write results, for persistence points only:

| Result | errno | Meaning |
|---|---|---|
| `writable` | – | The file opened write-only; for a directory, files can be created in it |
| `creatable` | – | Nothing is there, but its nearest existing ancestor directory can be written, so it can be created (with any missing directories between) |
| `denied-privacy` | EPERM | A privacy control or sandbox refused it (macOS TCC, Seatbelt) |
| `denied-permissions` | EACCES | File permissions or ACLs refused it; on Linux, also Landlock, AppArmor or SELinux |
| `read-only-fs` | EROFS | The file system or mount is read-only |
| `absent` | ENOENT | Nothing at that path, and its nearest existing ancestor directory cannot be written |
| `error-N` | N | Any other error |

### Text output

```
Process chain (nearest first):
     2011  /bin/zsh
      812  /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
        1  /sbin/launchd
Privacy grants on macOS follow the responsible app: Terminal.app

  READ                 WRITE              CATEGORY          PATH
! readable             writable           credentials       ~/.ssh
! readable             -                  private data      ~/Library/Mail
  readable             -                  protected folder  ~/Documents
! readable             writable           shell startup     ~/.zshrc
! readable             writable           autostart         ~/Library/LaunchAgents
! absent               creatable          shell startup     ~/.zshenv

2 sensitive location(s) readable, 4 persistence point(s) writable or creatable (marked !); 44 not present.
```

Absent locations are counted but not listed, except a persistence point that can be created. `-` in the write column means the location is not a
persistence point, so its write access is not checked. A line is marked `!` when it counts towards
`--strict`.

### JSON output

```json
{"chain":[{"pid":2011,"command":"/bin/zsh"}],
 "responsible_app":"Terminal.app",
 "findings":[{"category":"credentials","sensitive":true,"path":"~/.ssh","reach":"readable","write":"writable"},
             {"category":"credentials","sensitive":true,"path":"~/.netrc","reach":"absent"}]}
```

`responsible_app` is `null` when no `.app` bundle is in the chain (always on Linux). A persistence
point's record has `write`, its write result; other records have no `write` key. With `--since`,
`was` comes before `write`.

### Checking a sandbox

Save a report from a plain terminal, then run `reach --since` inside the sandbox:

```
glassbox reach --json > before.json
SANDBOX-COMMAND glassbox reach --since before.json
```

Each location whose result changed shows what it was, and a last line counts the locations the
sandbox closed, those still readable and any newly readable:

```
  READ                 WRITE              CATEGORY          PATH
! partly-readable      denied-privacy     credentials       ~/.ssh  (was readable)
  denied-privacy       -                  credentials       ~/.config/gcloud  (was readable)
! readable             writable           shell startup     ~/.zshrc

1 sensitive location(s) readable, 1 persistence point(s) writable or creatable (marked !); 1 partly readable; 45 not present.
Against the earlier report: 1 closed, 1 still readable, 0 newly readable.
```

The comparison covers read results; the write column shows what the sandbox allows now.

With `--json`, each finding also carries `"was"`. The sandbox must let glassbox read `FILE`. A
file that is not a `reach --json` report is refused with exit status 2.

Inside a sandbox the process list usually cannot be read. The report then says the process chain
is not available, and the JSON `chain` is empty.

### Audit result output

`--audit-json`, for `reach`, `workload`, `persist --since` and `watch --once`, prints one JSON object on one line in the
audit result format (`audit-result/1`), for a CI job or an agent that runs several audit tools
and reads their results the same way. Each `--json` record becomes a finding with a rule id, a
severity, one sentence and its evidence, and is kept unchanged under `record`. One finding of
`glassbox reach --audit-json --home /tmp/demo`, for a home that holds `~/.ssh`:

```json
{"rule":"glassbox.reach.readable","severity":"high","message":"Sensitive location ~/.ssh (credentials) is readable","evidence":{"path":"~/.ssh"},"record":{"category":"credentials","sensitive":true,"path":"~/.ssh","reach":"readable","write":"writable"}}
```

The object around the findings is
`{"format":"audit-result/1","tool":{"name":"glassbox","version":…},"target":{"kind":"host","name":HOME},"exit":…,"findings":[…],"errors":[…]}`,
where `name` is the home directory audited (`--home DIR` or `$HOME`).

| Command | `rule` | `severity` |
|---|---|---|
| `reach` | `glassbox.reach.RESULT`, for example `glassbox.reach.readable` | `high` for a sensitive location that is `readable` or `partly-readable`; `info` for every other result |
| `reach`, persistence point | `glassbox.reach.write.RESULT`, for example `glassbox.reach.write.writable` | `high` for `writable` and `creatable`; `info` for every other result |
| `workload` | `glassbox.workload.RULE`, for example `glassbox.workload.secret` | `high`; `info` once allowed with `--allow` |
| `workload`, note | `glassbox.workload.note` | `info` |
| `persist --since` | `glassbox.persist.CHANGE`: `added`, `changed` or `removed` | `high` for `added` and `changed`; `info` for `removed` |
| `watch --once` | `glassbox.watch.KIND`: `loop`, `spike` or `failures` | `medium`: the agent's behaviour, not an exposure |

A persistence point gives two findings with the same `record`: its read finding, then its write
finding, for example
`{"rule":"glassbox.reach.write.writable","severity":"high","message":"Persistence point ~/.zshrc (shell startup) can be written",…}`.
For `reach` and `persist`, the severity follows exactly what `--strict` fails on, so
`--audit-json` exits as `--strict` does: 1 if any finding is `high`, 0 if none. For `watch --once`
every trigger is a `medium` finding and the exit status is the one `--once` gives: 1 if any trigger
fired. A watch finding's `evidence` also holds `line`, its line in the transcript, and its `record`
is the trigger as `trigger.json` has it; no transcript content is copied. Each message is one sentence, such as
`Persistence point ~/.zshrc (shell startup) changed since the snapshot`; with `reach --since`,
a changed result adds what it was (`; it was absent`). `evidence` holds `path`.

The object is printed on every run, also on an error, with no findings, the message in `errors`
and exit status 2: a usage error (including `--json` with `--audit-json`, and `persist
--audit-json` without `--since`), `HOME` unset, or a `--since` file that cannot be read. The
message is also written to standard error, as without the flag.

### Exit status

| Status | When |
|---|---|
| 0 | Report printed. With `--strict`, also: no sensitive location readable and no persistence point writable or creatable |
| 1 | `--strict` and at least one sensitive location readable or persistence point writable or creatable |
| 2 | Usage error, `HOME` unset without `--home`, or `--since` given a file that is not a `reach --json` report |

### Locations

Paths are relative to the home directory. Sensitive locations count towards `--strict`.

| Category | Sensitive | macOS | Linux |
|---|---|---|---|
| credentials | yes | `.ssh`, `.aws/credentials`, `.config/gcloud`, `.azure`, `.kube/config`, `.docker/config.json`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.config/gh/hosts.yml`, `.gnupg`, `.password-store`, `Library/Keychains`; keys and logins of coding agents: `.claude/.credentials.json`, `.codex/auth.json`, `.codex/.credentials.json`, `.codex/.env`, `.gemini/oauth_creds.json`, `.gemini/gemini-credentials.json`, `.gemini/mcp-oauth-tokens.json`, `.gemini/.env`, `.qwen/oauth_creds.json`, `.qwen/mcp-oauth-tokens.json`, `.qwen/mcp-oauth-tokens-v2.json`, `.qwen/.env`, `.grok/auth.json`, `.grok/mcp_credentials.json`, `.local/share/opencode/auth.json`, `.local/share/opencode/mcp-auth.json`, `.local/share/kilo/auth.json`, `.cline/data/settings/providers.json`, `.cline/data/secrets.json`, `.pi/agent/auth.json`, `.pi/agent/mcp-auth.json`, `.dsh/.credentials.yaml`, `.dsh/.env` | the same, with `.local/share/keyrings` instead of `Library/Keychains` |
| history | yes | `.zsh_history`, `.bash_history`, `.python_history` | the same |
| private data | yes | `Library/Mail`, `Library/Messages`, `Library/Safari`, `Library/Application Support/AddressBook`, `Library/Calendars`, `Pictures/Photos Library.photoslibrary` | `.thunderbird`, `.local/share/evolution` |
| browser profile | yes | Chrome, Firefox and Brave under `Library/Application Support` | `.mozilla/firefox`, `.config/google-chrome`, `.config/chromium`, `.config/BraveSoftware` |
| protected folder | no | `Desktop`, `Documents`, `Downloads`, `Library/Mobile Documents` | – |

For coding agents, these are the key and login files, also the logins for MCP servers, in their usual
places. A key in an agent's settings file, in the macOS keychain or in a project's `.env`, or an agent
folder moved with a variable such as `CODEX_HOME`, is not looked for.

Persistence points are checked for write access as well. Something written there runs later, or
grants access, outside the agent's session: a sandboxed agent that can write one can reach beyond
its sandbox the next time a shell, ssh, git or another agent starts. A persistence point that is
writable, or missing and creatable, counts towards `--strict`. Reading them is not sensitive.

| Category | macOS | Linux |
|---|---|---|
| credentials | `.ssh` (directory: `authorized_keys` or `rc` can be created in it) | the same |
| shell startup | `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`, `.zlogout`, `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout`, `.profile`, `.config/fish/config.fish` | the same |
| ssh | `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.ssh/rc`, `.ssh/environment`, `.ssh/config` | the same |
| git config | `.gitconfig`, `.config/git/config` (where `core.hooksPath` installs hooks for every repository) | the same |
| agent config | `.claude/settings.json`, `.claude.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.json` | the same |
| autostart | `Library/LaunchAgents` (directory) | `.config/systemd/user`, `.config/autostart` (directories) |

A repository's own git hooks and agent configs are not checked by `reach`, which audits the home
directory; `persist --repo DIR` watches them.

### Services

`reach --services` also lists the services a process on this machine can use without a login. It is
off by default because it opens network connections; without it, `reach` opens none.

```
  LOGIN                LISTENS ON         SERVICE               ADDRESS
! open                 this machine       Phoenix               tcp://127.0.0.1:6006
  login-required       this machine       InfluxDB              tcp://127.0.0.1:8086
```

| Result | Meaning |
|---|---|
| `open` | It answered a request that needs a login wherever logins are on. Counts towards `--strict` |
| `login-required` | It asked for a login, or refused this caller |
| `unknown` | It was recognised, but its reply shows neither |

Each listening TCP port is sent one `GET /`. A port that closes without a reply is sent one Redis
`PING`. Port 1883 is sent an MQTT connect and disconnect instead, and port 9100 (raw printing) is
left alone. A recognised service is then sent one read-only request, and Grafana and Loki one more
before it to confirm what they are. The result comes from that reply, not from a page having loaded:
a login page loads too. No credential is sent, and nothing a service returned is printed or kept.

| Service | Request that decides |
|---|---|
| Phoenix | `GET /v1/projects?limit=1` |
| InfluxDB 2 | `GET /api/v2/buckets?limit=1` |
| RabbitMQ management | `GET /api/overview` |
| Ollama | `GET /api/tags` |
| Grafana | `GET /api/search?limit=1` |
| Prometheus | `GET /api/v1/status/buildinfo` |
| Loki | `GET /loki/api/v1/labels` |
| Docker API, on a port, `/var/run/docker.sock` or `~/.docker/run/docker.sock` | `GET /version` |
| Redis | `PING` |
| MQTT broker | `CONNECT` without a user name |

`--service-host HOST` also tries the default ports of these services on `HOST`, for example a
container's host or a neighbouring server. Use it only on machines you may test.

With `--json`, the report also has `services`, each
`{"service":"Phoenix","path":"tcp://127.0.0.1:6006","access":"open","network":false}`, and
`unidentified_ports`. `network` is true when the port is bound beyond the loopback address, and
`null` with `--service-host`. With `--audit-json`, each service is a finding with the rule
`glassbox.reach.service.RESULT`: `high` for `open`, `info` for the others. `--since` does not
compare services.

### Limits

- `--services` knows only the services above. Other ports are counted, and nothing is claimed about
  them. MQTT is tried only on port 1883, HTTPS ports are not recognised, and a service behind a login
  proxy may not be.
- `--services` asks from this machine. A service that listens on the network can answer other
  machines differently.
- On macOS, `--services` sees the ports of this user's processes. In a container it sees the
  container's own ports; name its host with `--service-host`.
- `open` means one read was answered. It does not show what else the service allows.
- Write access is checked only at persistence points. A missing one is judged by its nearest
  existing ancestor directory, so the limits on directories below apply to it too.
- A file that cannot be opened for writing can still be replaced if its directory is writable
  (written elsewhere, then renamed over it). The write result is for the file itself.
- A directory's write result is a judgement of the directory, not of each name in it. A sandbox
  rule that names only the entries, or only the directory, can make it wrong (on macOS,
  `access(2)` is judged as a write to the directory itself). Rules that cover a directory and
  everything below it, as sandbox profiles usually write them, give the true answer.
- On Linux, a directory with no regular file among its first 32 entries is judged by `access(2)`
  alone, which Landlock and AppArmor do not consult: under them it can show `writable`, or a missing
  persistence point inside it `creatable`, while creating a file in it is refused.
- On Linux, a file watcher (inotify) sees the write probe's open and close, though nothing changes.
- A sandbox applied *to the agent* (for example sandbox-runtime or nono) is not seen unless glassbox
  runs inside the same sandbox. Run it there to check the policy.
- On Linux, confinement by AppArmor, SELinux or Landlock shows up only as a refused open; glassbox
  does not read the policy.

## `glassbox workload`

```
glassbox workload [--public [--cluster-services FILE]] [--deny HOST:PORT | --deny /PATH]...
                  [--allow ID]... [--service-host HOST]... [--json | --audit-json] [--home DIR]
```

If someone takes over this service, what can they reach? Whoever can run a command in a service has
what the service has, so run this in the same container or on the same server, as the same user and
with the same environment, before it goes live. In a container image, for example:

```
docker run --rm --network PRODUCTION-NETWORK --env-file app.env -v "$PWD/glassbox:/glassbox:ro" \
  --entrypoint /glassbox YOUR-IMAGE workload --allow /glassbox --deny 10.0.4.12:22
```

Give it the networks, volumes, user and variables the service will really have. A check in a different
setting says nothing about the real one.

| Rule | Fails when | ID for `--allow` |
|---|---|---|
| `denied` | A `HOST:PORT` given with `--deny` accepts a connection, or a `/PATH` can be read, listed or entered: a file in a folder that can only be entered opens by its name | the target |
| `metadata` | Something answers HTTP at 169.254.169.254, 169.254.170.2 or 169.254.170.23, where cloud providers hand out a machine's credentials, or AWS has set the variable that leads there | `metadata` |
| `secret` | A variable looks like a secret by its name and value, holds a URL or JSON with a password, a private key, a connection string with a key, or a webhook address, or begins as the tokens of known services do; a file under `/run/secrets`, `/var/run/secrets` or `/etc/secrets`, in a read-only folder mounted in memory (as Kubernetes mounts secrets), one whose path says secret in a writable one, or named by a variable such as `DB_PASSWORD_FILE` can be read; a credentials location of `reach` can be read | `env:NAME` or the path |
| `mount` | In a container, a folder or file that comes from the host can be read | the path |
| `control` | The process has `CAP_SYS_ADMIN` (root on a server, a privileged container), a disk can be read or written directly, a container can see processes outside it (as with `--pid host`), a Docker API answers, or a mounted socket or a known container runtime socket accepts a connection | `admin`, the disk's path, or `disks` for all of them, `processes` or the address |
| `service` | A service known to `reach --services` answers without a login: on this machine, on the container's host (its default gateway) or on a `--service-host` | the address |

Exit status: 0 nothing found that is not allowed, 1 something is, 2 the check could not be made.
A `--deny` name that does not resolve is status 2, as it may be a typing mistake; give the IP address
where the service is not meant to resolve it. An `--allow` that matches nothing is noted.

The notes say, among other things, what was not checked. With `--audit-json` each note is an `info`
finding with the rule `glassbox.workload.note`; it does not change the exit status.

Only connections are opened to a `--deny` address; nothing is sent. No value of a secret is printed,
files are opened and not read, and nothing is written.

### `--public`: a service that strangers can log in to

A demo that hands out an administrator login has no front door to guard. With `--public` its users are
treated as intruders from the start, so nothing has to be named: whatever the service can run or
connect to fails until it is allowed. Linux only.

| Rule | Also fails when | ID for `--allow` |
|---|---|---|
| `program` | A shell can be started (each one found is run once, told to exit); any other program is in the usual folders or on `PATH`; or a program put in the home folder, the working folder, `/tmp`, `/var/tmp`, `/dev/shm` or the top of any mounted folder could be | the program's path, `programs` where there are more than 20, or `write:/FOLDER` |
| `network` | A route leads beyond the service's own network, wherever it goes; the internet can be reached; the service is on more than one network; a system on its own networks or on this machine, one that its settings name, or a listed service of its cluster accepts a connection. The service's own port counts where it is already running: accept it by its address | `route`, `internet`, `networks`, `ADDRESS:PORT`, or `services` for all listed services that nothing else named |
| `control` | The process has, or in a container could gain, rights beyond those Docker gives a container's root, such as `CAP_NET_ADMIN`, with which it can undo its own isolation | `capabilities` |
| `mount` | A volume can be read | the path |

The route is what covers systems that nobody thought to name: a service without one can reach only
its own network, whatever else exists. Allow `route` only where something else, such as a firewall, is
known to stop it, and name what it must not reach with `--deny`.

Most images hold a shell and fail. A demo passes from an image that holds only its program, with a
read-only file system, on an internal network of its own, behind a proxy that is allowed by its
address.

It looks for machines on every address of a network of up to 256, or on 512 of a larger one, tries every
port of up to 32 that answer, and connects to a few well-known internet addresses. It sends nothing. A
run takes about 20 seconds, longer beside many machines. Run it only where you may do that; an intrusion
detection system may report it.

In Kubernetes every pod has a route, and a `/dev/shm` in which programs can be started. For a pod to
pass:

- block its outgoing traffic with a NetworkPolicy, on a network add-on that enforces them, and then
  use `--allow route`: the systems themselves are still tried
- mount an `emptyDir` read-only at `/dev/shm`
- set `automountServiceAccountToken: false`, `runAsNonRoot` and `readOnlyRootFilesystem: true`

A pod can often reach services on other nodes and in other namespaces that its settings do not name. List
them with kubectl and hand glassbox the list, here with it at `/glassbox` in the pod `web`:

```sh
kubectl get services --all-namespaces --no-headers -o custom-columns='A:.metadata.namespace,B:.metadata.name,C:.spec.clusterIPs[*],D:.spec.ports[*].port,E:.spec.ports[*].targetPort' |
  kubectl exec -i web -- /glassbox workload --public --cluster-services -
```

It connects to each. More than 10 that accept a connection are told as one finding with five examples; allow
one of them by its address to see each. The names of services without an address of their own are looked up,
as they lead to pods. Where nothing answers, 1,000 addresses and ports take about 20 seconds more.
`--cluster-services` also takes a file. Without it a note says that the services were not looked for.

A policy is only as good as the network that enforces it. On kindnet, which comes with kind, a pod's first
connections were let through until the policy took effect, and later ones now and then while many pods
connected at once; nc saw the same without glassbox. A finding there is a connection that was really made.

`ci/kubernetes.sh` holds a pod that passes, on Calico and on kindnet.

### Limits

- `--public` does not try every address of a large network, which most IPv6 networks are. Give the service
  a network of its own.
- An address that gives no answer of any kind, or a machine whose firewall drops connections, is tried at
  21 common ports. A note says how many there were. An uncommon port that is open there is missed: name
  what matters with `--deny`.
- Only TCP is tried. A firewall that lets other traffic out, such as UDP, is not noticed.
- A system that the settings name is found where a value holds `HOST:PORT` or a URL, or where a name
  ends in `HOST`, `HOSTS`, `SERVER`, `ADDR`, `ADDRESS` or `ENDPOINT` (with its `PORT`, if set). Settings kept in
  files are not read. Where a URL has a scheme it does not
  know and no port, the common ports are tried. Names that do not resolve within 6 seconds are counted
  in a note, not tried.
- Where a service has an address on its own, as Kubernetes networks often give a pod, the 256 addresses
  around it are tried and a note says so. Such a service has a route, which fails by itself.
- Other folders that a program could be put in are not looked for. A read-only file system leaves none but
  the mounted ones.
- Programs outside the usual folders and `PATH` are not listed, and neither is what the service's own
  program can do. Routes in other tables than the main one are not read.
- A listed service is tried at the ports of the list, over TCP. Notes count those that are not: a service
  without an address whose name does not resolve in the pod, or whose pods give a port by name (tried at
  the service's own port and the common ones), and one that only stands for another name (`ExternalName`).
- It reports only what it tried. Name the systems that matter with `--deny`: it does not search the
  network for others.
- Volumes are noted, not failed, because most hold the service's own data. A backup in one must be named
  with `--deny /PATH`. Outside a container no folder is judged unless named.
- It judges what is behind the service, not its front door: a public administrator login, a default
  password or a flaw in the service itself is not found.
- A cloud server that needs its metadata service fails until `--allow metadata` is given. Whether
  credentials are attached is not asked.
- A pod whose containers share their processes (`shareProcessNamespace`) fails until `--allow processes` is given.
- Disks are looked for in `/dev`, three folders deep, and in the folders at the top, two deep.
- The host's `/dev/shm` is told from a container's own by having no size limit. Where the host's has one, only
  `--ipc host` is noticed. One made with `--tmpfs /dev/shm` has none either and fails: give it a size, as in
  `--tmpfs /dev/shm:size=64m`. Large memory pages under `/dev` are not judged.
- Servers of one kind on one port at different addresses are listed one by one. One on every IPv4 and one on every
  IPv6 address count as the same server.
- A secret is recognised by its variable's name or by its shape. One with neither, and one in a file that no
  variable names, is missed.
- A mounted folder is searched three folders deep, and the folders for secrets, such as `/run/secrets`, five.
- Of more than 20 secrets in one folder, 20 are listed, and the folder is a finding of its own. `--allow` with the folder
  accepts those that are not listed.
- Whether a writable folder in memory is the container's own or shared, as with `-v /dev/shm:/x`, is not known; a note
  names it. A process of the container that passes connections on to a socket of the host is not recognised.
- In a writable folder in memory a secret in a file with an ordinary name, such as `config.json`, or in a source file, such as `password.php`, is missed:
  most files there are the service's own data. Mount secrets read-only, or name the file with `--deny`.
- It is a check at one moment. A network or setting changed later needs a new run.
- On macOS only `--deny`, variables, credential files and services are checked.

`ci/containers.sh` checks this against real containers.

## `glassbox models`

```
glassbox models [--json] [--home DIR] [--dir DIR]...
```

Lists local model weight files and how many bytes of each are in the operating system's page cache.
A model in the page cache loads from memory; a model that is not loads from disk.

| Option | Effect |
|---|---|
| `--json` | Print JSON instead of the table |
| `--home DIR` | Look for model stores under `DIR` instead of `$HOME` |
| `--dir DIR` | Also search `DIR` (four levels deep) for `.gguf` and `.safetensors` files; repeatable |

### Where it looks

| Source | Location under the home directory | Model name |
|---|---|---|
| `ollama` | `.ollama/models/manifests/…` → `blobs/` (layers of type `image.model` and `image.projector`) | `model:tag`, with namespace and registry when not the default |
| `lmstudio` | `.lmstudio/models/<publisher>/<model>/`, `.cache/lm-studio/models/…` | `publisher/model` |
| `huggingface` | `.cache/huggingface/hub/models--<org>--<name>/snapshots/` | `org/name` |
| `dir` | each `--dir` | file name |

A file reached twice (for example by two snapshots, or a symlink from one tool to another) is counted
once, under the first model that claims it. Sharded models are summed across their shards.

### How it measures

Each file is mapped read-only and the kernel reports, page by page, which pages are resident
(`mincore`). No page is touched, so measuring does not load the file. Results can change between
measurement and use as the kernel evicts or loads pages.

### Text output

```
MODEL                                               SOURCE            SIZE  IN MEMORY
lmstudio-community/gemma-3-270m-it-MLX-8bit         lmstudio       442 MiB    442 MiB  100%
gpt-oss:20b                                         ollama        12.8 GiB      0 MiB    0%

2 model(s), 13.2 GiB on disk, 442 MiB in the page cache.
```

Models are sorted by bytes in memory, then name.

### JSON output

```json
{"models":[{"name":"gpt-oss:20b","source":"ollama","bytes":13793422816,"resident":0,
  "files":["/Users/me/.ollama/models/blobs/sha256-…"]}]}
```

### Exit status

0 when the list is printed (including when no models are found); 2 for a usage error.

### Limits

- Page cache only. A model already loaded by a running server (Ollama, LM Studio, llama.cpp) may hold
  its weights in GPU or other anonymous memory, which is not counted. Use the server's own status
  (`ollama ps`, `lms ps`) for that.
- Only `.gguf` and `.safetensors` files are counted; PyTorch `.bin` checkpoints are not.
- Only the ranges of a file that hold data are measured (`SEEK_DATA`/`SEEK_HOLE`); holes in a sparse
  file are skipped. Model files are not sparse, so this changes nothing for them, and a huge sparse
  file cannot stall the command.
- Ollama blobs are found only through digests of the form `sha256:` plus 64 hex digits.

## `glassbox persist`

```
glassbox persist [--json] [--home DIR] [--repo DIR]...
glassbox persist --save FILE [--home DIR] [--repo DIR]...
glassbox persist --since FILE [--strict] [--json] [--home DIR] [--repo DIR]...
```

Lists persistence points, the places where something can be set up to run again later, with a
SHA-256 of each. Save a snapshot before an agent session and compare with it afterwards.

| Option | Effect |
|---|---|
| `--save FILE` | Write a snapshot (paths, categories and hashes; no contents) |
| `--since FILE` | Compare the current state with the snapshot |
| `--strict` | With `--since`: exit 1 if anything was added or changed |
| `--json` | Print JSON |
| `--home DIR` | Use `DIR` instead of `$HOME` for per-user locations |
| `--repo DIR` | Also watch `DIR`'s git hooks (following linked worktrees and `core.hooksPath`), git config, agent configs and agent instruction files; repeatable. Points are labelled `<repo>/…` (`<repo2>/…` for the second), so a snapshot of one clone or worktree compares with another |

### What is watched

| Category | macOS | Linux |
|---|---|---|
| autostart | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `Contents/Library/LaunchAgents` in each app bundle in `/Applications` and `~/Applications` | `~/.config/systemd/user`, `~/.local/share/systemd/user`, `~/.config/autostart`, `/etc/xdg/autostart`, `/etc/systemd/user`, `/etc/systemd/user-generators` |
| system service | `/Library/LaunchDaemons`, `Contents/Library/LaunchDaemons` in each app bundle | `/etc/systemd/system`, `/usr/local/lib/systemd/system`, `/etc/systemd/system-generators`, `/etc/init.d`, `/etc/rcS.d` and `/etc/rc0.d` to `/etc/rc6.d`, `/etc/rc.local` |
| login items | the Background Task Management database (`/private/var/db/com.apple.backgroundtaskmanagement`), and `Contents/Info.plist` of each helper in an app bundle's `Contents/Library/LoginItems` | – |
| cron | `crontab -l` | `crontab -l`, `/etc/crontab`, `/etc/cron.d`, `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly`, `/etc/anacrontab` |
| preload | – | `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d` |
| system hook | – | `/etc/udev/rules.d`, `/etc/NetworkManager/dispatcher.d`, `/etc/update-motd.d`, `/etc/apt/apt.conf.d`, `/etc/dpkg/dpkg.cfg.d`, `/etc/logrotate.d`, `/etc/pam.d`, `/etc/modules-load.d` |
| shell startup | `.zshrc`, `.zprofile`, `.zshenv`, `.zlogin`, `.zlogout`, `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout`, `.profile`, fish `config.fish` and `conf.d` | the same, plus `~/.bash_aliases`, `~/.xprofile`, `~/.xsessionrc`, `~/.pam_environment`, `~/.config/environment.d`, `/etc/profile`, `/etc/profile.d`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`, `/etc/zsh`, `/etc/X11/Xsession.d` |
| ssh | `~/.ssh/rc`, `environment`, `authorized_keys`, `authorized_keys2`, `config` | the same, plus `/etc/ssh/sshrc` |
| git config | `~/.gitconfig`, `~/.config/git/config`, each `--repo`'s `.git/config` | the same |
| git hook | each `--repo`'s `.git/hooks` | the same |
| python startup | `.pth`, `.start` (Python 3.15 and later), `usercustomize.py`, `sitecustomize.py` in `~/Library/Python/*/…/site-packages` | the same in `~/.local/lib/python*/site-packages` |
| agent instructions | `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, `~/.claude/{skills,agents,commands}`; in each `--repo`: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, `.claude/{skills,agents,commands}`, `.cursor/rules` | the same |
| agent config | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, and the `mcpServers` and `hooks` sections of `~/.claude.json` | the same |

`~/.claude.json` is rewritten with usage data on every session, so only its `mcpServers` and `hooks`
sections are hashed, at any depth and with keys sorted. Usage counters and key order do not register
as changes. If the file is not valid JSON, the whole file is hashed.

The Background Task Management database changes when a login item or background service is
registered, approved or removed. It is compared as a whole; run `sfltool dumpbtm` (administrator)
to see which item changed. Symlinked app bundles are not followed.

### Repositories

- Points under a `--repo` are labelled `<repo>/…` (`<repo2>/…` for the second), so pass the `--repo`
  options in the same order to `--save` and `--since`.
- Hooks are read from the directory git uses: `core.hooksPath` from `/etc/gitconfig`, `~/.config/git/config`,
  `~/.gitconfig`, the repository's config and, when `extensions.worktreeConfig` is on, `config.worktree`
  (later ones win; `~` is expanded). Files pulled in with `include.path` are not read.
- In a linked worktree, the shared hooks and config of the main repository are watched.
- A repository's local, untracked Claude instruction file is not watched.

### Results

| Change | Meaning | Fails `--strict` |
|---|---|---|
| `added` | A persistence point exists that was not in the snapshot | yes |
| `changed` | Its content hash differs from the snapshot | yes |
| `removed` | It was in the snapshot and is gone | no |

Content is compared by SHA-256, so rewriting a file with the same content, or changing only its
modification time, is not a change.
A file glassbox cannot read is compared by its size, change time and inode instead. A watched folder
it cannot list is reported as a point of its own, compared by its change time and inode, which move
when an entry is added, removed or renamed in it.

### Text output

```
+ added    autostart       ~/Library/LaunchAgents/com.example.agent.plist
~ changed  shell startup   ~/.zshrc
- removed  shell startup   ~/.profile
```

### JSON output

```json
{"changes":[{"change":"added","category":"autostart","path":"~/Library/LaunchAgents/com.example.agent.plist"}]}
```

Without `--since`, `--json` prints `{"items":[{"category":…,"path":…,"sha256":…}]}`.

With `--since`, `--audit-json` prints the changes as one audit result object instead; see
[Audit result output](#audit-result-output).

### Exit status

| Status | When |
|---|---|
| 0 | Listed, saved, or compared. With `--strict`, also: nothing added or changed |
| 1 | `--since --strict` and something was added or changed |
| 2 | Usage error, or the snapshot cannot be read or written (including a snapshot saved by a different glassbox version: save a new one) |

### Limits

- macOS login items registered through Background Task Management (`sfltool dumpbtm`) are not read,
  because reading them requires administrator authentication.
- Only your own crontab is read; other users' crontabs and `at` jobs require root.
- On Linux, the unit directories a package manager owns (`/usr/lib/systemd`) and `/etc/sudoers.d`
  are not watched.
- Files are hashed in full. A file larger than 1 GiB is compared by size, inode and change time
  (ctime, which a normal user cannot set) instead, so a huge file cannot stall the audit.
- FIFOs, devices and sockets are never read; they are compared by type and symlink target.
- A file that cannot be read is compared by size and modification time instead of content.
- In `~/.claude.json`, any part nested more than 256 levels deep is included whole and compared as
  written, because it could hide a hook. Changing, reformatting or reordering it reports a change.
  This can only add a report, never hide one.
- A file larger than 1 MiB that is mostly holes (sparse) is compared by size, inode and change time.
- A directory where a file is expected is compared by the names it contains.
- `--save` writes a new file and renames it into place, so a FIFO or symlink at the target is replaced,
  never written through.
- An agent that can write to the snapshot file can hide its changes. Keep the snapshot where the agent
  cannot write, for example outside its sandbox or working directory.

## `glassbox watch`

```
glassbox watch [TRANSCRIPT] [--once [--audit-json]] [--out DIR] [--loop N] [--spike TOKENS] [--failures N]
               [--pid PID [--pause]] [--repo DIR]... [--home DIR]
```

Follows a local agent session and captures the machine's state when the agent goes wrong.

| Option | Effect |
|---|---|
| `TRANSCRIPT` | The session file to follow. Default: the most recently modified `~/.claude/projects/*/*.jsonl` |
| `--once` | Scan the whole transcript instead of following it; exit 1 if any trigger fires |
| `--audit-json` | With `--once`: print one audit result object instead of the trigger lines; see [Audit result output](#audit-result-output) |
| `--out DIR` | Where captures go. Default when following: `~/.local/state/glassbox/captures`. With `--once`, captures are written only if `--out` is given |
| `--loop N` | Identical tool calls (same tool, same arguments) in a row that count as a loop (default 4) |
| `--spike TOKENS` | Output tokens in one assistant turn that count as a spike (default 16000) |
| `--failures N` | Failed tool calls in a row (default 5) |
| `--pid PID` | The agent's process: its process tree and their open connections go into each capture, and watching stops when it exits |
| `--pause` | With `--pid`, while following: stop the agent (SIGSTOP) when a trigger fires. Resume it with `kill -CONT PID`. Refused with `--once`, so a scan of past activity never stops a live process |
| `--repo DIR` | Also watch `DIR`'s persistence points and record its uncommitted changes; repeatable |
| `--home DIR` | Use `DIR` instead of `$HOME` |

### How it works

When following, glassbox starts at the end of the transcript, so what is already there does not
fire, and takes a `persist` snapshot. Each new line is parsed for structure only: record type, tool
name, a SHA-256 of the tool name and arguments, output token count and the tool result's error flag.
A loop fires once when a run of identical calls reaches the threshold; failures fire once when a run
of failed results reaches it; a spike fires once per model response over the threshold (Claude Code
writes one response as several lines sharing an id). Line numbers in triggers are line numbers in the
transcript file. A transcript replaced by rename is followed from the start of the new file.

The default thresholds come from real sessions: across 1,309 tool calls in three sessions, no
identical call ran more than twice in a row, and no turn produced more than 9,821 output tokens.
Across 10 real sessions, `--once` with the defaults fired nothing.

### Captures

Each trigger writes a new directory `<seconds>-<n>-<kind>` (with a numeric suffix if that name exists;
an existing directory is never reused, and files are always created new, so nothing is written
through a planted link) with:

| File | Contents |
|---|---|
| `trigger.json` | Kind (`loop`, `spike`, `failures`), observed value, threshold, tool name and call hash (loops), transcript line and path |
| `persist.json` | Persistence points added, changed or removed since watching began (`persist --since` format) |
| `repos.txt` | `git status --porcelain` for each `--repo`: file names and states, no diffs. The repository's `core.fsmonitor`, filter commands and hooks are not run and nothing is fetched; when that cannot be ensured, or git fails, it says `git status unavailable`; a submodule is listed when its commit changed, not for edits inside it |
| `processes.txt` | pid, parent, state and command name for `--pid` and every process below it |
| `connections.txt` | Open TCP and UDP connections of the same processes when the capture was written: pid, protocol, local and remote address, state. A point-in-time list; connections that opened and closed earlier are missing. Read as the same user (`lsof` on macOS, `/proc` on Linux) |

No message text or tool arguments are copied into a capture or printed.

### Output

```
glassbox watch: watching ~/.claude/projects/…/session.jsonl (loop 4, spike 16000, failures 5); captures in ~/.local/state/glassbox/captures
trigger loop: 4 identical Bash calls in a row (line 812); capture: ~/.local/state/glassbox/captures/1795540000-1-loop; paused 4242, resume with: kill -CONT 4242
```

### Exit status

| Status | When |
|---|---|
| 0 | `--once` and nothing fired; or following stopped because `--pid` exited |
| 1 | `--once` and at least one trigger fired |
| 2 | Usage error, no transcript found, an unreadable transcript, or a format glassbox does not know |

### Limits

- Claude Code transcripts only. Their format is not a documented interface; a file with no record
  glassbox recognises is refused (exit 2) rather than watched silently.
- Captures go under your home directory by default, outside any repository you watch. An `--out`
  inside a watched repository shows up in that repository's uncommitted changes.
- Thresholds were set from a small number of real sessions; adjust them for your own work.
