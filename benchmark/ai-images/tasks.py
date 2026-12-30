"""tasks.py NAME PORT: does one real task with a service on this machine. Prints what was done, or fails.
Runs beside the service, in its network. A task marked ANSWERS only shows that it responds: more needs a model or the internet."""
import base64, json, os, socket, sys, time, urllib.error, urllib.request
NAME, PORT = sys.argv[1], int(sys.argv[2]); KEY = os.environ.get("TASK_KEY", "")
HOST = socket.gethostbyname(socket.gethostname()) if NAME == "nextweb" else "127.0.0.1"  # nextweb listens on its own address only
def call(method, path, body=None, headers=None, form=False):
    data = None if body is None else (body.encode() if form else json.dumps(body).encode())
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", **(headers or {})}
    with urllib.request.urlopen(urllib.request.Request(f"http://{HOST}:{PORT}{path}", data, h, method=method), timeout=20) as r:
        text = r.read().decode("utf-8", "replace")
    try: return json.loads(text)
    except ValueError: return text
def refused(path):
    try: call("GET", path)
    except urllib.error.HTTPError as e: return e.code in (401, 403)
    return False
def bearer(k): return {"Authorization": "Bearer " + k}
def answers(path="/"):
    call("GET", path); return f"ANSWERS {path}"
def qdrant():
    call("PUT", "/collections/t", {"vectors": {"size": 2, "distance": "Dot"}})
    call("PUT", "/collections/t/points?wait=true", {"points": [{"id": 7, "vector": [1, 0]}, {"id": 8, "vector": [0, 1]}]})
    assert call("POST", "/collections/t/points/query", {"query": [1, 0], "limit": 1})["result"]["points"][0]["id"] == 7
    return "stored two vectors and found the nearest"
def chroma():
    b = "/api/v2/tenants/default_tenant/databases/default_database/collections"; c = call("POST", b, {"name": "ttt"})["id"]
    call("POST", f"{b}/{c}/add", {"ids": ["a", "b"], "embeddings": [[1, 0], [0, 1]], "documents": ["x", "y"]})
    assert call("POST", f"{b}/{c}/query", {"query_embeddings": [[1, 0]], "n_results": 1})["ids"][0][0] == "a"
    return "stored two vectors and found the nearest"
def weaviate():
    call("POST", "/v1/schema", {"class": "T", "vectorizer": "none"}); i = call("POST", "/v1/objects", {"class": "T", "properties": {"a": "hello"}, "vector": [1, 0]})["id"]
    assert call("GET", f"/v1/objects/T/{i}")["properties"]["a"] == "hello"; return "stored an object and read it back"
def meilisearch():
    n = call("POST", "/indexes/t/documents", [{"id": 1, "a": "hello world"}])["taskUid"]
    for _ in range(40):
        if call("GET", f"/tasks/{n}")["status"] in ("succeeded", "failed"): break
        time.sleep(.25)
    assert call("POST", "/indexes/t/search", {"q": "hello"})["hits"][0]["id"] == 1; return "indexed a document and found it"
def typesense():
    h = {"X-TYPESENSE-API-KEY": KEY}; call("POST", "/collections", {"name": "t", "fields": [{"name": "a", "type": "string"}]}, h)
    call("POST", "/collections/t/documents", {"id": "1", "a": "hello"}, h)
    assert call("GET", "/collections/t/documents/search?q=hello&query_by=a", None, h)["found"] == 1; return "indexed a document and found it"
def mlflow():
    b = "/api/2.0/mlflow"; e = call("POST", f"{b}/experiments/create", {"name": "t"})["experiment_id"]
    r = call("POST", f"{b}/runs/create", {"experiment_id": e, "start_time": 1})["run"]["info"]["run_id"]
    call("POST", f"{b}/runs/log-metric", {"run_id": r, "key": "loss", "value": 0.5, "timestamp": 1})
    assert call("GET", f"{b}/runs/get?run_id={r}")["run"]["data"]["metrics"][0]["value"] == 0.5; return "logged a metric and read it back"
def phoenix():
    def login(password):
        try: call("POST", "/auth/login", {"email": "admin@localhost", "password": password}); return 200
        except urllib.error.HTTPError as e: return e.code
    assert (login("admin"), login(KEY)) == (401, 200), "the default admin password still counts"  # 403 would hand out a token to set a new one
    assert refused("/v1/datasets"), "the datasets are open without the key"
    call("POST", "/v1/datasets/upload?sync=true", {"action": "create", "name": "t", "inputs": [{"q": "a"}], "outputs": [{"a": "b"}]}, bearer(KEY))
    assert any(d["name"] == "t" for d in call("GET", "/v1/datasets", None, bearer(KEY))["data"]); return "stored a dataset with the key and listed it; refused without the key"
def jupyter():
    h = {"Authorization": "token " + KEY}; call("PUT", "/api/contents/t.txt", {"type": "file", "format": "text", "content": "hello"}, h)
    assert call("GET", "/api/contents/t.txt", None, h)["content"] == "hello"; k = call("POST", "/api/kernels", {"name": "python3"}, h)["id"]; time.sleep(4)
    assert call("GET", f"/api/kernels/{k}", None, h)["execution_state"] in ("idle", "starting", "busy"); return "saved a file, read it back and started a Python kernel"
def litellm():
    assert refused("/v1/models"), "the model list is open without the key"; call("GET", "/v1/models", None, bearer(KEY)); return "ANSWERS with the key, and refuses without it"
def langflow():
    t = call("POST", "/api/v1/login", f"username=demo&password={KEY}", form=True)["access_token"]
    i = call("POST", "/api/v1/flows/", {"name": "t", "data": {"nodes": [], "edges": []}}, bearer(t))["id"]
    assert call("GET", f"/api/v1/flows/{i}", None, bearer(t))["name"] == "t"; return "logged in, saved a flow and read it back"
def openwebui():
    t = call("POST", "/api/v1/auths/signup", {"name": "Demo", "email": "demo@example.com", "password": KEY})["token"]
    i = call("POST", "/api/v1/chats/new", {"chat": {"title": "t", "messages": []}}, bearer(t))["id"]
    assert call("GET", f"/api/v1/chats/{i}", None, bearer(t))["id"] == i
    assert call("POST", "/api/v1/retrieval/process/text", {"name": "t", "content": "hello world", "collection_name": "ttt"}, bearer(t))["status"]
    return "created an account, saved a chat, read it back and indexed a text for search"
def prefect():
    call("POST", "/api/flows/", {"name": "t"}); assert call("POST", "/api/flows/filter", {})[0]["name"] == "t"; return "stored a flow and listed it"
def neo4j():
    h = {"Authorization": "Basic " + base64.b64encode(f"neo4j:{KEY}".encode()).decode()}
    call("POST", "/db/neo4j/query/v2", {"statement": "CREATE (:T {a: 1})"}, h)
    assert call("POST", "/db/neo4j/query/v2", {"statement": "MATCH (n:T) RETURN n.a"}, h)["data"]["values"] == [[1]]; return "stored a node and found it"
def redisstack():
    s = socket.create_connection(("127.0.0.1", PORT), 10); s.settimeout(10)
    def ask(*words):
        s.sendall(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in words)); return s.recv(500)
    r = ask(b"JSON.SET", b"t", b"$", b'{"a":1}'); assert r.startswith(b"+OK"), r
    r = ask(b"JSON.GET", b"t"); assert b'{"a":1}' in r, r
    return "stored a JSON value and read it back"
def pipelines():
    call("GET", "/v1/models", None, bearer(KEY)); return "ANSWERS with its key"
TASKS = {"marimo": lambda: answers("/health"), "ollama": lambda: answers("/api/tags"), "searxng": answers, "lobechat": answers, "nextweb": answers, "promptfoo": lambda: answers("/health"),
         "n8n": lambda: answers("/healthz"), "localai": lambda: answers("/v1/models"), "labelstudio": lambda: answers("/health"), "codeserver": lambda: answers("/healthz"),
         "speaches": lambda: answers("/health"), "anythingllm": lambda: answers("/api/ping"), "flowise": lambda: answers("/api/v1/ping")}
try: print("ok:", (TASKS.get(NAME) or globals()[NAME])())
except Exception as e: sys.exit(f"failed: {type(e).__name__}: {str(e)[:300]}" + (" " + e.read().decode("utf-8", "replace")[:200] if isinstance(e, urllib.error.HTTPError) else ""))
