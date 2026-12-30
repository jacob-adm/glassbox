"""task2.py speaches|pipelines HOST KEY: the real task of these two apps."""
import json, sys, time, urllib.error, urllib.request, uuid
app, host, key = sys.argv[1:4]
def call(url, body=None, h=None, method=None, t=170):
    with urllib.request.urlopen(urllib.request.Request(url, body, h or {}, method=method), timeout=t) as r: x = r.read().decode()
    try: return json.loads(x)
    except ValueError: return x
def form(files, fields=()):
    b = uuid.uuid4().hex; out = b"".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields)
    for k, n, data in files: out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{n}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + data + b"\r\n"
    return out + f"--{b}--\r\n".encode(), {"Content-Type": f"multipart/form-data; boundary={b}"}
try:
    if app == "speaches":
        u, m = f"http://{host}:8000/v1", "Systran/faster-whisper-tiny.en"; call(f"{u}/models/{m}", b"", method="POST")
        b, h = form([("file", "s.wav", open("/w/sentence.wav", "rb").read())], [("model", m)]); t = call(f"{u}/audio/transcriptions", b, h)["text"]
        assert all(w in t.lower() for w in ("quick", "brown", "fox", "lazy", "dog")), t; print("ok: downloaded a model and heard:", t.strip())
    else:
        u, a = f"http://{host}:9099", {"Authorization": "Bearer " + key}; b, h = form([("file", "plugin.py", open("/w/plugin.py", "rb").read())]); call(f"{u}/pipelines/upload", b, {**h, **a}); time.sleep(3)
        ids = [m["id"] for m in call(f"{u}/v1/models", None, a)["data"]]; assert "plugin" in ids, ids
        r = call(f"{u}/v1/chat/completions", json.dumps({"model": "plugin", "stream": False, "messages": [{"role": "user", "content": "abc"}]}).encode(), {**a, "Content-Type": "application/json"})["choices"][0]["message"]["content"]
        assert r == "backwards: cba", r; print("ok: uploaded a plugin and it answered:", r)
except urllib.error.HTTPError as e: sys.exit(f"failed: {e.code} {e.url} {e.read()[:300]}")
except Exception as e: sys.exit(f"failed: {type(e).__name__} {str(e)[:300]}")
