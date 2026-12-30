"""localai.py PORT: installs a small model from LocalAI's own list and asks it a question."""
import json, sys, time, urllib.error, urllib.request
u, m = f"http://127.0.0.1:{sys.argv[1]}", "smollm2-1.7b-instruct"
def call(path, body=None, t=300):
    with urllib.request.urlopen(urllib.request.Request(u + path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=t) as r: return json.loads(r.read())
try:
    j = call("/models/apply", {"id": m})["uuid"]; t0 = time.time()
    while time.time() - t0 < 900:
        s = call(f"/models/jobs/{j}")
        if s.get("processed"): break
        time.sleep(5)
    if s.get("error"): sys.exit(f"failed: install: {json.dumps(s['error'])[:400]} {s.get('message','')[:300]}")
    print(f"installed in {time.time()-t0:.0f} s:", str(s.get("message"))[:120], [x["id"] for x in call("/v1/models")["data"]]); r = call("/v1/chat/completions", {"model": m, "max_tokens": 30, "messages": [{"role": "user", "content": "What is the capital of France? Answer in one short sentence."}]})
    a = r["choices"][0]["message"]["content"].strip(); assert a, r; print("ok: installed a model from its list and it answered:", a[:120])
except urllib.error.HTTPError as e: sys.exit(f"failed: {e.code} {e.url} {e.read()[:500]}")
except Exception as e: sys.exit(f"failed: {type(e).__name__} {str(e)[:300]}")
