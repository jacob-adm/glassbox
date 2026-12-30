"""measure.py GLASSBOX OUT [NAME...]: runs every image of images.json by default and with protections, does its task, checks it with glassbox.
Three images at a time. Everything it starts is named s27-* and removed. The random key of a run is replaced by KEY in what is saved."""
import json, pathlib, secrets, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
import time
HERE = pathlib.Path(__file__).resolve().parent; GB, OUT = str(pathlib.Path(sys.argv[1]).resolve()), pathlib.Path(sys.argv[2]).resolve(); OUT.mkdir(parents=True, exist_ok=True)
IMAGES = json.loads((HERE / "images.json").read_text()); FLAGS = "noexec,nosuid,mode=1777"
def d(*a, t=180): return subprocess.run(["docker", *a], capture_output=True, text=True, errors="replace", timeout=t)
def one(name, mode):
    s = IMAGES[name]; key = secrets.token_hex(16); c = f"s27-{name}-{mode}"; put = lambda v: v.replace("KEY", key)
    env = {**s.get("env", {}), **(s.get("hard_env", {}) if mode == "protected" else {})}
    args = ["--platform", "linux/arm64", "--name", c, "--network", c, "-v", f"{GB}:/glassbox-check:ro"]
    for k, v in env.items(): args += ["-e", f"{k}={put(v)}"]
    if mode == "default":
        if s.get("volume") or s.get("default_volume"): args += ["-v", f"{c}:{s.get('volume') or s['default_volume']}"]
    else:
        args += ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", s.get("user", "1000")]
        for p in ["/tmp", "/var/tmp", *([s["volume"]] if s.get("volume") and not (s["volume"] == "/root/.ollama") else []), *s.get("scratch", [])]: args += ["--tmpfs", f"{p}:{FLAGS}"]
        for p in s.get("exec_scratch", []): args += ["--tmpfs", f"{p}:exec,nosuid,mode=1777"]  # programs can run from here: an exception the row must name
        if s.get("hard_workdir"): args += ["-w", s["hard_workdir"]]
    r = {"name": name, "mode": mode, "image": s["image"]}
    try:
        d("pull", "-q", "--platform", "linux/arm64", s["image"], t=3600)
        d("network", "create", "--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", c)
        run = d("run", "-d", *args, s["image"], *[put(x) for x in s.get("cmd", [])]); time.sleep(s["wait"])
        r["state"] = d("inspect", c, "--format", "{{.State.Status}} {{.State.ExitCode}}").stdout.strip() or "not started: " + run.stderr.strip()[-200:]
        if r["state"].startswith("running"):
            if name == "pgvector":
                q = d("exec", c, "psql", "-U", "postgres", "-tAc", "CREATE EXTENSION vector; CREATE TABLE t(v vector(2)); INSERT INTO t VALUES ('[1,0]'),('[0,1]'); SELECT v FROM t ORDER BY v <-> '[1,0]' LIMIT 1")
                r["task"] = "ok: stored two vectors and found the nearest" if "[1,0]" in q.stdout else "failed: " + (q.stderr or q.stdout)[-200:]
            elif name == "fasterwhisper": r["task"] = "none: it downloads its model first, and these runs have no internet"
            else:
                for _ in range(4):
                    q = d("run", "--rm", "--platform", "linux/arm64", "--network", f"container:{c}", "-e", f"TASK_KEY={key if 'KEY' in json.dumps([s.get('env'), s.get('cmd'), s.get('hard_env')]) or name == 'openwebui' else ''}", "-v", f"{HERE}/tasks.py:/tasks.py:ro", "python:3.12.11-slim", "python3", "-B", "/tasks.py", name, str(s["port"]))
                    r["task"] = (q.stdout if q.returncode == 0 else q.stdout + q.stderr).strip()[-400:]
                    if q.returncode == 0 or "refused" not in r["task"]: break
                    time.sleep(12)
            # The user that owns the app's port is the app. The first process can be a starter that runs as root.
            q = d("run", "--rm", "--platform", "linux/arm64", "--network", f"container:{c}", "python:3.12.11-slim", "python3", "-c", f"print(*sorted({{int(l.split()[7]) for f in ('tcp','tcp6') for l in open('/proc/net/'+f).readlines()[1:] if l.split()[3]=='0A' and int(l.split()[1].split(':')[1],16)=={s['port']}}}))")
            r["app_users"] = [int(x) for x in q.stdout.split()]; app = r["app_users"][0] if len(r["app_users"]) == 1 else None
            if app is None: r["app_user_unknown"] = True
            who = ["--user", str(app)] if app is not None else []
            j = d("exec", *who, c, "/glassbox-check", "workload", "--public", "--allow", "/glassbox-check", "--audit-json")
            try: r["glassbox"] = json.loads(j.stdout)
            except ValueError: r["glassbox_error"] = (j.stderr or j.stdout)[-300:]
            r["user"] = app
            q = d("exec", *who, c, "sh", "-c", "for t in curl wget nc ssh apt apk pip npm uv git python3 perl gcc node sudo; do command -v $t >/dev/null 2>&1 && echo $t; done; true"); r["tools"] = q.stdout.split() if q.returncode == 0 else []
            r["writable"] = [v for v in json.loads(d("inspect", c, "--format", "{{json .Mounts}}").stdout) if v["Type"] == "volume" and d("exec", *who, c, "sh", "-c", f"test -w '{v['Destination']}'").returncode == 0]
            r["can_write"] = {p: d("exec", *who, c, "sh", "-c", f"test -w '{p}'").returncode == 0 for p in s.get("must_write", [])}
            r["writable"] = [v["Destination"] for v in r["writable"]]
        r["log"] = (lambda l: (l.stdout + l.stderr)[-1500:])(d("logs", "--tail", "15", c))
        i = json.loads(d("image", "inspect", s["image"]).stdout)[0]
        r.update(digest=i["RepoDigests"][0], created=i["Created"], size=i["Size"], image_user=i["Config"].get("User", ""), image_env=[e.split("=")[0] for e in i["Config"].get("Env") or []], volumes=sorted(i["Config"].get("Volumes") or {}))
    except Exception as e: r["error"] = f"{type(e).__name__}: {e}"[:300].replace(key, "KEY")
    finally: d("rm", "-fv", c); d("network", "rm", c); d("volume", "rm", "-f", c)
    r["options"] = [a.replace(key, "KEY").replace(GB, "GLASSBOX") for a in args]; (OUT / f"{name}.{mode}.json").write_text(json.dumps(r, indent=1).replace(key, "KEY"))
    g = r.get("glassbox", {}).get("findings", []); print(f"{name:13} {mode:9} {r.get('state','')[:40]:12} user={r.get('user')} findings={sum(f['severity']=='high' for f in g)} | {r.get('task', r.get('error', ''))[:150]}", flush=True)
if __name__ == "__main__":
    names = sys.argv[3:] or list(IMAGES)
    d("pull", "-q", "--platform", "linux/arm64", "python:3.12.11-slim", t=3600)  # runs the tasks
    with ThreadPoolExecutor(3) as pool: list(pool.map(lambda n: [one(n, m) for m in ("default", "protected")], names))
