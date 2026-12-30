"""task3.py anythingllm|labelstudio HOST KEY: the real task of these two apps."""
import json, sys, time, urllib.error, urllib.request
app, host, key = sys.argv[1:4]
def call(method, path, body=None, h={}, raw=False, t=120):
    r = urllib.request.Request(f"http://{host}{path}", None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json", **h}, method=method)
    with urllib.request.urlopen(r, timeout=t) as x: x = x.read().decode()
    return x if raw or not x else json.loads(x)
try:
    if app == "anythingllm":
        w = call("POST", ":3001/api/workspace/new", {"name": "study"})["workspace"]["slug"]; call("POST", f":3001/api/workspace/{w}/update", {"chatMode": "chat"})  # its agent mode answers over another channel
        s = call("POST", f":3001/api/workspace/{w}/stream-chat", {"message": "What is the capital of France? Answer in one short sentence.", "attachments": []}, raw=True)
        parts = [json.loads(l[6:]) for l in s.splitlines() if l.startswith("data: ")]; bad = [p["error"] for p in parts if p.get("error")]; t = "".join(p.get("textResponse") or "" for p in parts if p["type"] in ("textResponse", "textResponseChunk"))
        assert t.strip() and not bad, (bad, s[:300]); assert "capital" in json.dumps(call("GET", f":3001/api/workspace/{w}/chats")); print("ok: answered and kept the chat:", t.strip()[:120])
    else:
        h = {"Authorization": "Token " + key}; c = '<View><Text name="t" value="$text"/><Choices name="c" toName="t"><Choice value="good"/><Choice value="bad"/></Choices></View>'
        p = call("POST", ":8080/api/projects", {"title": "study", "label_config": c}, h)["id"]; call("POST", f":8080/api/projects/{p}/import", [{"text": "hello"}], h); time.sleep(2)
        i = call("GET", f":8080/api/tasks?project={p}", None, h)["tasks"][0]["id"]; call("POST", f":8080/api/tasks/{i}/annotations/", {"result": [{"from_name": "c", "to_name": "t", "type": "choices", "value": {"choices": ["good"]}}]}, h)
        e = call("GET", f":8080/api/projects/{p}/export?exportType=JSON", None, h); assert e[0]["annotations"][0]["result"][0]["value"]["choices"] == ["good"], e; print("ok: imported an item, labelled it and exported it with its label")
except urllib.error.HTTPError as e: sys.exit(f"failed: {e.code} {e.url} {e.read()[:300]}")
except Exception as e: sys.exit(f"failed: {type(e).__name__} {str(e)[:400]}")
