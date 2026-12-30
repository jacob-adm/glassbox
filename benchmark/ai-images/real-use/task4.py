"""task4.py n8n|promptfoo|searxng|weaviate|openwebui HOST KEY: the real task, through the running app's own web server."""
import json, re, sys, time, urllib.error, urllib.request
app, host, key = sys.argv[1:4]; PORT = {"n8n": 5678, "promptfoo": 3000, "searxng": 8080, "weaviate": 8080, "openwebui": 8080}[app]; cookie = ""
ASK = "What is the capital of France? Answer in one short sentence."
def call(method, path, body=None, h={}, raw=False, t=120):
    global cookie
    r = urllib.request.Request(f"http://{host}:{PORT}{path}", None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json", **({"Cookie": cookie} if cookie else {}), **h}, method=method)
    with urllib.request.urlopen(r, timeout=t) as x:
        if x.headers.get("Set-Cookie"): cookie = x.headers["Set-Cookie"].split(";")[0]
        x = x.read().decode()
    return x if raw or not x else json.loads(x)
def n8n():
    b = {"browser-id": "study"}; call("POST", "/rest/owner/setup", {"email": "demo@example.com", "firstName": "A", "lastName": "B", "password": "Aa1" + key}, b)
    n = [{"id": "a", "name": "Hook", "type": "n8n-nodes-base.webhook", "typeVersion": 2, "position": [0, 0], "webhookId": "study", "parameters": {"path": "study", "responseMode": "lastNode"}},
         {"id": "b", "name": "Sum", "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [200, 0], "parameters": {"jsCode": "return [{json:{answer: 6*7}}];"}}]
    w = call("POST", "/rest/workflows", {"name": "study", "nodes": n, "connections": {"Hook": {"main": [[{"node": "Sum", "type": "main", "index": 0}]]}}, "settings": {}, "active": False}, b)["data"]
    try: call("POST", f"/rest/workflows/{w['id']}/activate", {"versionId": w["versionId"]}, b)
    except urllib.error.HTTPError: call("PATCH", f"/rest/workflows/{w['id']}", {"active": True, "versionId": w["versionId"]}, b)
    time.sleep(2); r = call("GET", "/webhook/study"); assert r == {"answer": 42}, r; return "a workflow was created, switched on and called over the web, and returned 42"
def promptfoo():
    j = call("POST", "/api/eval/job", {"prompts": ["What is the capital of {{country}}? Answer in one short sentence."], "providers": ["ollama:chat:small"], "tests": [{"vars": {"country": "France"}, "assert": [{"type": "icontains", "value": "Paris"}]}]})["id"]
    for _ in range(60):
        s = call("GET", f"/api/eval/job/{j}")
        if s["status"] != "in-progress": break
        time.sleep(1)
    assert s["status"] == "complete", str(s)[:300]
    r = call("GET", "/api/results")["data"]; assert len(r) == 1 and (r[0]["numTests"], r[0]["passRate"]) == (1, 100), r; return "its server ran a prompt test against a model, which passed, and stored the result"
def searxng():
    r = call("GET", "/search?q=docker+documentation", None, {"User-Agent": "Mozilla/5.0", "Accept": "text/html", "Accept-Language": "en"}, raw=True); n = len(re.findall(r'<article class="result', r)); assert n, r[:200]; return f"a web search returned {n} results"
def weaviate():
    call("POST", "/v1/schema", {"class": "S", "vectorizer": "none", "properties": [{"name": "a", "dataType": ["text"]}]})
    for a, v in (("east", [1, 0]), ("north", [0, 1])): call("POST", "/v1/objects", {"class": "S", "properties": {"a": a}, "vector": v})
    r = call("POST", "/v1/graphql", {"query": "{Get{S(nearVector:{vector:[0.9,0.1]},limit:1){a}}}"}); assert r["data"]["Get"]["S"] == [{"a": "east"}], r; return "stored two vectors and found the nearest"
def openwebui():
    t = {"Authorization": "Bearer " + call("POST", "/api/v1/auths/signup", {"name": "Demo", "email": "demo@example.com", "password": key})["token"]}; m = [x["id"] for x in call("GET", "/api/models", None, t)["data"]]; assert "small:latest" in m, m
    a = call("POST", "/api/chat/completions", {"model": "small:latest", "stream": False, "messages": [{"role": "user", "content": ASK}]}, t)["choices"][0]["message"]["content"].strip(); assert a
    assert call("POST", "/api/v1/retrieval/process/text", {"name": "t", "content": "hello world", "collection_name": "ttt"}, t)["status"]; return f"a model answered through it: {a[:100]} It also indexed a text for search."
try: print("ok:", globals()[app]())
except urllib.error.HTTPError as e: sys.exit(f"failed: {e.code} {e.url} {e.read()[:400]}")
except Exception as e: sys.exit(f"failed: {type(e).__name__} {str(e)[:400]}")
