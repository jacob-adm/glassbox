# Before you put a demo online

A public demo that gives visitors an administrator login has let the intruder in already. What
matters is what they can do from there. This page takes one breach that began that way, says which
check covers each step, and names the test that proves the check on real systems.
[The study](public-demo-study.md) records how the check was built and what its testing corrected.

## What happened

On 8 December 2026 the Apache Software Foundation identified unauthorized access to its systems. Its
[notice](https://infra.apache.org/blog/security-notice-2026.html) of 21 December says that:

- the access was traced to a public demo of Apache Syncope, which gave administrator credentials for
  testing
- a component that Syncope includes by default let an administrator run commands on the server
  (CVE-2026-149407, addressed in Syncope 4.1.5 and 4.2.0)
- the access included some internal systems, and backups and credentials stored there
- it does not believe that any project's source code or releases were affected

The notice does not say how the intruder got from the demo to the internal systems.

## Which check covers which step

Run where the demo runs, as its user, before it goes online:

```
glassbox workload --public
```

| Step | What fails the check | Proved by |
|---|---|---|
| A visitor is an administrator | Nothing: that was intended, so every visitor counts as an intruder | |
| They run commands on the server | A shell or any other program can be started, or a program can be put somewhere and started | `demo with a shell`, `demo with a place to put programs`, `demo with a folder in memory that takes programs` |
| They reach internal systems | A machine beside the demo accepts a connection on any port, a route leads beyond the demo's own network, or it is on a second network. None of them has to be named | `demo with an internal system beside it, not named`, `demo with an internal system on an uncommon port`, `demo with a route to systems nobody named`, `demo on two networks` |
| They read backups | A volume or a folder of the host can be read | `demo with a volume`, `demo with a folder of the host` |
| They read credentials | A secret can be read in the environment, a mounted file or the cloud provider's metadata service | `demo with a secret`, `demo with a secret in a folder`, `ci/cloud.sh` |

The names are cases in `ci/containers.sh`. Each takes a sealed demo that otherwise passes, opens the hole
it is named for, in real containers, and requires glassbox to fail and to name that hole.
`ci/kubernetes.sh` does the same on a real cluster with network policies. Both run on every change.

## What this does not show

- That it would have stopped this breach. Apache has not published how the demo was set up or how the
  intruder moved on. What can be said is that a demo from which programs can be started, or internal
  systems reached, does not pass.
- That a vulnerable program is safe to run. glassbox does not look for flaws in the demo itself: keep
  it updated.
- Anything, unless it is run. It reports; the network and container settings do the stopping. Make it a
  required step, so that exit status 1 keeps the demo offline.
- Later changes. Run it again when the demo, its settings or its network change.

[The limits](commands.md#glassbox-workload) list what it cannot see.

## A demo that passes

- **An image that holds the program and nothing else**, such as one built `FROM scratch`, so that there is
  no shell or tool to start.
- **A read-only file system** and a user that is not root: `--read-only --user 65534`.
- **A network of its own**, with no way out and without the host on it:
  `docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated demo`
  (Docker 28 or later). On an internal network without that option, the host's own services, such as
  SSH, still answer at the gateway address.
- **No secrets, volumes or folders of the host.**
- **A proxy in front** that visitors come through. The demo has to be able to answer it, not to connect to
  it, but where they share a network the proxy's port is found: accept it by its address with `--allow`.

`ci/containers.sh` builds this one, and `ci/kubernetes.sh` one for Kubernetes.

An ordinary image does not pass, and is not meant to. The official Grafana 12.0.0 image, on an ordinary
Docker network with an InfluxDB beside it that nothing in its settings names, had 25 findings. Among them:

```
! secret    environment variable GF_SECURITY_ADMIN_PASSWORD looks like a secret
! program   the shell /bin/sh can be started
! program   the program /usr/bin/curl can be started
! program   a program put in /tmp can be started
! network   the internet can be reached (1.1.1.1:53 accepts a connection)
! network   a route leads beyond the service's own network (0.0.0.0/0 on eth0), to systems this check does not know
! network   172.22.0.2:8086 accepts a connection from here
```

The last one is the InfluxDB.
