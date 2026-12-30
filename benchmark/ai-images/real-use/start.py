"""start.py NAME MODE [DOCKER-ARGS...]: starts one image of the dataset as s29-NAME-MODE on the network s29.
MODE default: the image as it comes, with the password it expects. MODE protected: the printed command, word for word, plus DOCKER-ARGS.
Needs two environment variables: DATASET, the folder of the dataset, and KEY, a random password. What was added is written to out/added.NAME.MODE.txt."""
import json, os, pathlib, shlex, subprocess, sys
name, mode, extra = sys.argv[1], sys.argv[2], sys.argv[3:]; key = os.environ["KEY"]; here = pathlib.Path(__file__).resolve().parent; data = pathlib.Path(os.environ["DATASET"])
row = next(r for r in map(json.loads, (data / "data/images.jsonl").open()) if r["name"] == name); spec = json.loads((here.parent / "images.json").read_text())[name]; c = f"s29-{name}-{mode}"
more = ["--platform", "linux/arm64", "--name", c, "--network", "s29", *extra]
if mode == "protected":
    words = [w.replace("$KEY", key) for w in shlex.split(row["command"])]; assert words[:3] == ["docker", "run", "-d"]; words = words[:3] + more + words[3:]
else:
    env = [x for k, v in spec.get("env", {}).items() for x in ("-e", f"{k}={v.replace('KEY', key)}")]; words = ["docker", "run", "-d", *more, *env, row["image"].rsplit(":", 1)[0] + "@" + row["digest"], *[x.replace("KEY", key) for x in spec.get("cmd", [])]]
subprocess.run(["docker", "network", "create", "s29"], capture_output=True); subprocess.run(["docker", "rm", "-fv", c], capture_output=True)
(here / "out").mkdir(exist_ok=True); (here / f"out/added.{name}.{mode}.txt").write_text("added: " + shlex.join(extra).replace(key, "KEY").replace(str(here), ".") + "\n")
r = subprocess.run(words, capture_output=True, text=True); print(c, "started" if r.returncode == 0 else r.stderr[-300:]); sys.exit(r.returncode)
