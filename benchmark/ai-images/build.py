"""build.py RESULTS OUT: makes data/images.jsonl and data/findings.jsonl from the measured files."""
import collections, json, pathlib, re, shlex, sys
HERE = pathlib.Path(__file__).resolve().parent; RES, OUT = map(pathlib.Path, sys.argv[1:3]); (OUT / "data").mkdir(parents=True, exist_ok=True)
SPEC = json.loads((HERE / "images.json").read_text())
ABOUT = {"qdrant": "vector database", "chroma": "vector database", "weaviate": "vector database", "meilisearch": "search engine", "typesense": "search engine", "redisstack": "in-memory database", "neo4j": "graph database", "pgvector": "Postgres with vectors",
 "ollama": "runs language models", "localai": "runs language models", "speaches": "speech to text and text to speech", "fasterwhisper": "speech to text", "litellm": "gateway to model providers", "openwebui": "chat interface", "pipelines": "plugin server for Open WebUI", "anythingllm": "chat with documents",
 "lobechat": "chat interface", "nextweb": "chat interface", "langflow": "builds AI workflows", "flowise": "builds AI workflows", "n8n": "workflow automation", "prefect": "runs data pipelines", "mlflow": "experiment tracking", "phoenix": "traces and evaluates AI apps", "promptfoo": "tests prompts",
 "labelstudio": "data labelling", "jupyter": "notebooks", "marimo": "notebooks", "codeserver": "VS Code in the browser", "searxng": "web search for AI apps"}
# Sixteen images did a real task in a second round, both ways: the fourteen that only answered a request at first, and two again.
REAL = {tuple(l.split(" ", 2)[:2]): l.split(" ", 2)[2].strip() for l in (HERE / "real-use/out/results.txt").read_text().splitlines()}
def added(name):
    f = HERE / f"real-use/out/added.{name}.protected.txt"; w = shlex.split(f.read_text().removeprefix("added:")) if f.exists() else []
    while "-p" in w: i = w.index("-p"); del w[i:i + 2]
    return re.sub(r"=KEY\b", "=$KEY", shlex.join(w)) or None
NOTE = {"litellm": "Needs a config file that names your models.", "neo4j": "The login name is neo4j. Its drivers use port 7687 too. Loads a library that it unpacks at startup, so /jna must allow programs to run. That one place stays open.",
 "flowise": "This image (version 3.1.2, ARM64) stopped at startup without the settings, with an error in its own session store. With the settings it stops earlier, because it cannot create a folder. Tested without internet.",
 "langflow": "The login name is demo.", "marimo": "The image starts without a login. Save notebooks in /app/data.",
 "localai": "Has no login by default. Downloads its backends, which are programs, to /backends, so that folder must allow programs to run. That one place stays open.", "speaches": "Models are downloaded to memory and are lost when the container stops.", "ollama": "Has no login of its own.", "redisstack": "Starts without a password.",
 "fasterwhisper": "Downloads its model at startup, so it could not be tested without internet. With the settings it does not start.",
 "phoenix": "The login name is admin@localhost. Without PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD the first visitor can sign in as admin with a known password and set a new one.", "openwebui": "Needs WEBUI_SECRET_KEY, because it cannot write its own key file. DATA_DIR moves its data to /data, so that the search model in the image stays in reach.", "anythingllm": "Needs SIG_KEY, SIG_SALT and JWT_SECRET, because it cannot write its own key file."}
def options(s, r):
    o, i, skip = r["options"], 0, {"--name", "--network", "--platform"}; kept = []
    while i < len(o):
        if o[i] in skip or (o[i] == "-v" and o[i + 1].startswith("GLASSBOX")): i += 2; continue
        kept.append(o[i]); i += 1
    return kept + [r["image"].split(":")[0] + "@" + r["digest"].split("@")[1]] + s.get("cmd", [])
def command(s, r):
    words = [re.sub(r"KEY$", "$KEY", w) if re.search(r"(^|[=/])s?KEY$", w) or w.endswith("api-key=KEY") else w for w in options(s, r)]
    return "docker run -d " + " ".join(f'"{w}"' if "$KEY" in w else shlex.quote(w) for w in words)
rows, finds, left = [], [], collections.Counter()
for name, s in SPEC.items():
    two = {m: json.loads((RES / f"{name}.{m}.json").read_text()) for m in ("default", "protected")}; a, b = two["default"], two["protected"]
    def facts(m):
        r = two[m]; out = {"places": set(), "shell": None}
        if "glassbox" not in r or r.get("user") is None: return None  # not checked as the user that runs the app
        given = {o.split("=")[0] for o in r["options"] if "KEY" in o.split("=", 1)[-1]}
        memory = [o.split(":")[0] for o, p in zip(r["options"][1:], r["options"]) if p == "--tmpfs"]
        out["shell"] = False
        for f in r["glassbox"]["findings"]:
            rule, msg, path = f["rule"].split(".")[-1], f["message"], f["evidence"]["path"]
            if path.startswith("/glassbox-check") or rule == "note": continue
            if msg.startswith("a program put in "): out["places"].add(path if path.startswith("/") else msg.split()[4])
            if "the shell " in msg: out["shell"] = True
            place = path.removeprefix("unix://").replace("/run/", "/var/run/", 1) if path.removeprefix("unix://").startswith("/run/") else path.removeprefix("unix://")
            if rule == "mount" and msg.endswith("is a volume and can be read and written") and path not in r["writable"]: msg = msg.replace("read and written", "read")
            why = "own port" if rule == "network" and "on this machine" in msg else "password made for the test" if path.startswith("env:") and path[4:] in given else "own file in a memory folder" if any(place == t or place.startswith(t + "/") for t in memory) and rule in ("secret", "control") else None
            if why: left[why] += 1; continue
            finds.append({"image": name, "run": m, "kind": rule, "finding": msg})
        return out
    d, p = facts("default"), facts("protected"); root = None if a.get("user") is None else a["user"] == 0
    ran = lambda r: r.get("state", "").startswith("running")
    for m in two:
        if (name, m) in REAL: two[m]["task"] = REAL[name, m].replace("ok: ", "ok: " + {"ollama": "downloaded a model and it answered: "}.get(name, "a model answered through it: "), 1) if name in ("ollama", "litellm", "nextweb") else REAL[name, m]
    def result(r): return "did not start" if not ran(r) else "not tested" if r["task"].startswith("none") else ("responds" if "ANSWERS" in r["task"] else "works") if r["task"].startswith("ok") else "failed"
    real = "ANSWERS" not in a.get("task", "") and a.get("task", "").startswith("ok")
    rows.append({"name": name, "image": s["image"], "digest": a["digest"].split("@")[1], "built": a["created"][:10], "size_mb": round(a["size"] / 1e6), "what_it_is": ABOUT[name], "port": s["port"],
      "root_by_default": root, "shell": d and d["shell"], "tools": a.get("tools", []) if d else None, "run_places_default": d and sorted(d["places"]), "run_places_with_settings": p and sorted(p["places"]),
      "default_result": result(a), "result_with_settings": result(b), "test": a["task"].removeprefix("ok: ").replace("ANSWERS", "responds at") if real else (a.get("task", "").replace("ok: ANSWERS ", "responds: ") if a.get("task", "").startswith("ok") else None),
      "added_for_test": added(name), "command": command(s, b) if result(b) in ("works", "responds") else None, "note": NOTE.get(name), "measured_with": "glassbox " + next(x["glassbox"]["tool"]["version"] for x in two.values() if "glassbox" in x) if d or p else None})
for n, data in (("images", rows), ("findings", finds)): (OUT / f"data/{n}.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in data))
c = collections.Counter
print(len(rows), "images", len(finds), "findings; left out", dict(left)); print("default", c(r["default_result"] for r in rows), "with settings", c(r["result_with_settings"] for r in rows)); t = [r for r in rows if r["run_places_default"] is not None]
print("checked by default", len(t), "root", sum(r["root_by_default"] is True for r in t), "of", sum(r["root_by_default"] is not None for r in t), "shell", sum(r["shell"] for r in t), "with places", sum(bool(r["run_places_default"]) for r in t)); q = [r for r in rows if r["run_places_with_settings"] is not None]
print("checked with settings", len(q), "with places", [(r["name"], r["run_places_with_settings"]) for r in q if r["run_places_with_settings"]])
for r in rows: print(f"{r['name']:13} root={str(r['root_by_default']):5} shell={str(r['shell']):5} {len(r['run_places_default'] or []) if r['run_places_default'] is not None else '-'}->{len(r['run_places_with_settings']) if r['run_places_with_settings'] is not None else '-'} {r['default_result']:13} {r['result_with_settings']}")
for n in ("qdrant", "langflow", "typesense", "neo4j", "phoenix"): print(next(r["command"] for r in rows if r["name"] == n))
