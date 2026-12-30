"""run.py DATASET RESULTS [NAME...]: starts each app as it comes and with the dataset's command, gives it its real task and writes the answers.

DATASET is the folder of the dataset, RESULTS the text file to write. Without names, all sixteen apps run.
The options an app needs on top of its command are in added.json. $KEY there becomes a new random password.
"""
import json, secrets, shlex, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
HERE = Path(__file__).resolve().parent; DATA, RESULTS = Path(sys.argv[1]), Path(sys.argv[2]); KEY = secrets.token_hex(16)
ROWS = {r["name"]: r for r in map(json.loads, (DATA / "data/images.jsonl").open())}; SPEC = json.loads((HERE.parent / "images.json").read_text()); ADDED = json.loads((HERE / "added.json").read_text())
PYTHON = "python:3.12.11-slim"; MODEL = "s29-ollama-protected"
ASK = {"ollama": (11434, "/v1/chat/completions", "", "downloaded a model and it answered: "), "litellm": (4000, "/v1/chat/completions", KEY, "a model answered through it: "), "nextweb": (3000, "/api/openai/v1/chat/completions", "nk-" + KEY, "a model answered through it: ")}
TASK = {"speaches": "task2.py", "pipelines": "task2.py", "anythingllm": "task3.py", "labelstudio": "task3.py", "n8n": "task4.py", "promptfoo": "task4.py", "searxng": "task4.py", "weaviate": "task4.py", "openwebui": "task4.py"}
PORT = {"localai": 8080, "lobechat": 3210, "codeserver": 8080, "marimo": 8080}  # used from this machine, through a published port
NAMES = sys.argv[3:] or [*ASK, *TASK, *PORT]; assert set(NAMES) <= {*ASK, *TASK, *PORT}, "unknown name"
def docker(*a, **k): return subprocess.run(["docker", *a], capture_output=True, text=True, **k)
def start(name, mode):
    c = f"s29-{name}-{mode}"; row, spec = ROWS[name], SPEC[name]; fill = lambda w: (f"{HERE}/" + w[2:] if w.startswith("./") else w).replace("$KEY", KEY)
    more = ["--platform", "linux/arm64", "--name", c, "--network", "s29", *(["-p", f"127.0.0.1::{PORT[name]}"] if name in PORT else []), *map(fill, shlex.split(ADDED.get(name, "")))]
    if mode == "default": words = ["run", "-d", *more, *[x for k, v in spec.get("env", {}).items() for x in ("-e", f"{k}={v.replace('KEY', KEY)}")], row["image"].rsplit(":", 1)[0] + "@" + row["digest"], *[x.replace("KEY", KEY) for x in spec.get("cmd", [])]]
    else:
        words = [fill(w) for w in shlex.split(row["command"])]; assert words[:3] == ["docker", "run", "-d"]; words = words[1:3] + more + words[3:]
        if mode == "noexec": assert sum("/backends:exec" in w for w in words) == 1; words = [w.replace("/backends:exec", "/backends:noexec") for w in words]
    docker("rm", "-fv", c); r = docker(*words); assert r.returncode == 0, r.stderr[-300:]; time.sleep(spec["wait"]); return c
def model(c):
    r = docker("exec", c, "sh", "-c", 'ollama pull qwen2.5:0.5b && printf "FROM qwen2.5:0.5b\\nPARAMETER num_thread 4\\nPARAMETER num_ctx 2048\\n" > /tmp/m && ollama create small -f /tmp/m'); assert r.returncode == 0, r.stderr[-300:]
def inside(*a): r = docker("run", "--rm", "--network", "s29", "-v", f"{HERE}:/w:ro", PYTHON, "python3", "-B", *a); return r.stdout + r.stderr
def task(name, mode):
    c = MODEL if (name, mode) == ("ollama", "protected") else start(name, mode)
    if name == "ollama" and c != MODEL: model(c)
    if name in ASK: port, path, key, words = ASK[name]; return inside("/w/ask.py", c, str(port), path, "small", *([key] if key else [])).replace("ok: ", "ok: " + words, 1)
    if name in TASK: return inside("/w/" + TASK[name], name, c, KEY)
    port = docker("port", c, str(PORT[name])).stdout.split()[0].rsplit(":", 1)[1]
    if name == "marimo": docker("exec", "-i", c, "sh", "-c", "cat > /app/data/n.py", input=(HERE / "notebook.py").read_text())
    r = subprocess.run([sys.executable, "-B", str(HERE / ("localai.py" if name == "localai" else "browser.py")), *([] if name == "localai" else [name]), port, *([] if name == "localai" else [KEY])], capture_output=True, text=True); out = r.stdout + r.stderr
    if name == "marimo" and "ok:" in out: assert "'product', 6 * 7" in docker("exec", c, "cat", "/app/data/n.py").stdout.replace('"', "'"), "the change is not in the saved file"
    return out
def one(name, mode):
    try: out = task(name, mode)
    except Exception as e: out = f"failed: {type(e).__name__} {e}"
    lines = [l for l in out.splitlines() if l.startswith(("ok: ", "failed: "))]; line = f"{name} {mode} " + (lines[-1] if lines else "failed: " + " ".join(out.split())[-300:])
    if f"s29-{name}-{mode}" != MODEL: docker("rm", "-fv", f"s29-{name}-{mode}")
    print(line.replace(KEY, "KEY"), flush=True); return line.replace(KEY, "KEY") + "\n"
NEED = any(n in ("ollama", "litellm") or MODEL in ADDED.get(n, "") for n in NAMES)  # apps that use the small model
if "speaches" in NAMES: assert (HERE / "sentence.wav").exists(), "record 'The quick brown fox jumps over the lazy dog' as sentence.wav first"
docker("network", "create", "s29")
try:
    for i in [PYTHON, *[ROWS[n]["image"].rsplit(":", 1)[0] + "@" + ROWS[n]["digest"] for n in {*NAMES, *(["ollama"] if NEED else [])}]]: r = docker("pull", "--platform", "linux/arm64", i); assert r.returncode == 0, r.stderr[-300:]
    if NEED: model(start("ollama", "protected"))
    out = []
    for n in NAMES:
        with ThreadPoolExecutor(2) as p: out += p.map(lambda m: one(n, m), ["default", "protected"])
        if n == "localai": out.append(one(n, "noexec"))
    RESULTS.write_text("".join(out))
finally: docker("rm", "-fv", MODEL); docker("network", "rm", "s29")
sys.exit(any(" failed: " in l and " noexec " not in l for l in out))
