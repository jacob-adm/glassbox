"""ask.py HOST PORT PATH MODEL [KEY]: sends one question in the common chat format, as another container would. Prints the answer."""
import json, sys, urllib.error, urllib.request
host, port, path, model, *key = sys.argv[1:]
b = {"model": model, "stream": False, "messages": [{"role": "user", "content": "What is the capital of France? Answer in one short sentence."}]}
h = {"Content-Type": "application/json", **({"Authorization": "Bearer " + key[0]} if key else {})}
try:
    r = json.loads(urllib.request.urlopen(urllib.request.Request(f"http://{host}:{port}{path}", json.dumps(b).encode(), h), timeout=100).read()); t = r["choices"][0]["message"]["content"].strip(); assert t; print("ok:", t[:160].replace("\n", " "))
except urllib.error.HTTPError as e: sys.exit(f"failed: {e.code} {e.read()[:400]}")
except Exception as e: sys.exit(f"failed: {type(e).__name__} {str(e)[:300]}")
