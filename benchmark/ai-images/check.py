"""check.py RESULTS DATASET VERSION: compares the tables and the page with the raw measurements, without using build.py."""
import json, re, sys
from pathlib import Path
RES, OUT, VERSION = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
I, F = ([json.loads(l) for l in (OUT / f"data/{n}.jsonl").open()] for n in ("images", "findings")); page = (OUT / "README.md").read_text()
raw = {(m, i["name"]): json.loads((RES / f"{i['name']}.{m}.json").read_text()) for i in I for m in ("default", "protected")}
assert len(I) == len({i["name"] for i in I}) == 30 and len(list(RES.glob("*.json"))) == 60
for r in raw.values(): assert "error" not in r and "glassbox_error" not in r, r["name"]; assert "glassbox" not in r or r["glassbox"]["tool"]["version"] == VERSION
msgs = lambda r: [f["message"] for f in r.get("glassbox", {}).get("findings", [])]
for i in I:
    a, b = raw["default", i["name"]], raw["protected", i["name"]]
    assert i["digest"] == a["digest"].split("@")[1] == b["digest"].split("@")[1] and re.fullmatch(r"sha256:[0-9a-f]{64}", i["digest"])
    for r, col in ((a, "run_places_default"), (b, "run_places_with_settings")):
        n = sum(m.startswith("a program put in ") for m in msgs(r)); seen = "glassbox" in r and r.get("user") is not None; assert (i[col] is None) == (not seen) and (not seen or len(i[col]) == n), (i["name"], col, i[col], n)
    assert i["root_by_default"] == (None if a.get("user") is None else a["user"] == 0); assert b.get("user") != 0, i["name"]
    for r, col in ((a, "default_result"), (b, "result_with_settings")):
        again = [l.split(" ", 2)[2].strip() for l in (Path(__file__).resolve().parent / "real-use/out/results.txt").open() if l.split(" ", 2)[:2] == [i["name"], r["mode"]]]; assert len(again) == 1 if r.get("task", "").startswith("ok: ANSWERS") else len(again) <= 1
        if again: r["task"] = again[0]
        up, t = r["state"].startswith("running"), r.get("task", "")
        assert i[col] == ("did not start" if not up else "not tested" if t.startswith("none") else "responds" if t.startswith("ok: ANSWERS") else "works" if t.startswith("ok:") else "failed"), (i["name"], col)
        if col == "default_result": assert i["test"] == (t.removeprefix("ok: ") if i[col] == "works" else None), (i["name"], "test")
        assert i[col] != "failed", (i["name"], t)
    c = i["command"]; assert (c is None) == (not i["result_with_settings"] in ("works", "responds"))
    if c:
        assert c.startswith("docker run -d ") and all(w in c for w in ("--read-only", "--cap-drop ALL", "no-new-privileges", i["digest"])) and re.search(r"--user (1000|999|7474|65532) ", c)
        assert "KEY" not in re.sub(r'\$KEY"|[A-Z_]*KEY=|MASTER_KEY', "", c), c; ex = re.findall(r"--tmpfs (\S+):exec", c); assert ex == {"neo4j": ["/jna"], "localai": ["/backends"]}.get(i["name"], []); assert all(b.get("can_write", {}).values()), i["name"]
for f in F: assert (f["run"], f["image"]) in raw and not re.search(r"mounted secret|/glassbox-check", f["finding"]), f
ok = [i for i in I if i["run_places_default"] is not None]; ps = [i for i in I if i["run_places_with_settings"] is not None]; known = [i for i in ok if i["root_by_default"] is not None]
def row(label, x, y): assert f"| {label} | in {x} | in {y} |" in page, (label, x, y)
assert len(ok) == len(ps) == len(known) == 28
shells = lambda m: sum(any("the shell " in t for t in msgs(raw[m, i["name"]])) for i in ok)
row("copy in their own program and start it", f"{sum(bool(i['run_places_default']) for i in ok)} of 28 images", f"{sum(bool(i['run_places_with_settings']) for i in ps)} of 28")
row("act as root, the container's administrator", f"{sum(i['root_by_default'] for i in known)} of 28", f"{sum(raw['protected', i['name']]['user'] == 0 for i in ps)} of 28")
row("use a shell that is already in the image", f"{shells('default')} of 28", f"{shells('protected')} of 28")
assert f"| `findings` | {len(F)} |" in page and all(f"`{c}`" in page for c in [*I[0], *F[0]])
added = json.loads((Path(__file__).resolve().parent / "real-use/added.json").read_text()); assert all(i["added_for_test"] == added.get(i["name"]) for i in I)
for w in ("works",): assert f"`{w}` ({sum(i['result_with_settings'] == w for i in I)} images)" in page
everything = page + "".join(p.read_text() for p in (OUT / "data").iterdir())
assert not [w for w in ("/Users/", "@gmail", "s27-") if w in everything] and not re.search(r"(?<![0-9a-f:])[0-9a-f]{32}(?![0-9a-f])", everything)
print("ok: 30 images,", len(F), "findings, page and tables match", len(raw), "raw measurements with glassbox", VERSION)
