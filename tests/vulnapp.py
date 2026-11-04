"""Deliberately vulnerable web app used by the integration tests.

Mimics the usual Express / PHP patterns on top of a real MongoDB:
  POST /login        findOne({username, password})        operator injection, JSON or bracket form
  POST /login2       findOne(req.body)                     operator + $expr/$where siblings
  GET  /search       find({username: q.username})          operator injection in query string
  GET  /express      find(req.query)                       query-string siblings
  GET  /js           $where "this.username == '" + name + "'"
  GET  /jsnum        $where "this.age == " + age
  POST /api/filter   find(body.filter)                     nested JSON
  GET  /blind        like /js but the response never changes   time-based only
  GET  /cookie       find({username: cookies.user})        bracket syntax in cookies (PHP style)
  GET  /profiles     find(req.query) on documents with different fields, nested objects and arrays
  POST /api/profiles find(req.body), JSON or bracket form
  POST /couch/find   Mango selector = req.body (spread), JSON or bracket form
  POST /couch/login  CouchDB Mango selector {username, password}     (needs --couch)
  GET  /couch/search Mango selector = req.query (spread)
  GET  /es/search    query_string "username:" + q                  (needs --es)
  GET  /es/phrase    query_string 'username:"' + q + '"'
  GET  /es/safe      term query, not vulnerable
  GET  /users/<name>/profile  $where "this.username == '" + <path segment> + "'"
  GET  /age/<n>/users         $where "this.age == " + <path segment>
  GET  /waf          like /search behind a naive WAF: 403 when the raw query string has '$'
  GET  /forms        HTML page with a login form (POST /login) and a search form (GET /search)
  GET  /safe         find({username: String(q.username)})  not vulnerable
  GET  /dyn          like /safe plus timestamps / nonces   not vulnerable, dynamic page

Run: python tests/vulnapp.py [--port 8099] [--mongo mongodb://127.0.0.1:27017]
"""

from __future__ import annotations

import argparse
import datetime
import json
import random
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

import httpx
import pymongo

USERS = [
    {"username": "admin", "password": "S3cr3t!Pass", "role": "admin", "age": 41, "email": "admin@corp.local"},
    {"username": "alice", "password": "alice123", "role": "user", "age": 29, "email": "alice@corp.local"},
    {"username": "bob", "password": "hunter2", "role": "user", "age": 35, "email": "bob@corp.local"},
]
PROFILES = [
    {"owner": "admin", "address": {"city": "Tashkent", "zip": "100000"}, "tags": ["ops", "dev"], "level": 9},
    {"owner": "alice", "phone": "+998901234567", "tags": ["qa"]},
    {"owner": "bob", "address": {"city": "Samarkand", "geo": {"lat": 39.65, "lng": 66.96}}, "active": True,
     "joined": datetime.datetime(2024, 1, 15, 9, 30)},
]
ES_EXTRA = {
    "admin": {"bio": "Platform owner and security lead", "nick": "The Boss", "born": "1984-03-02T08:00:00Z", "active": True},
    "alice": {"bio": "QA engineer", "nick": "Ally", "born": "1996-11-20T12:00:00Z", "active": True},
    "bob": {"bio": "Backend developer on call", "nick": "Bobby B", "born": "1990-07-07T00:00:00Z", "active": False},
}
FORMS_PAGE = """<html><head><title>Portal</title></head><body>
<form id="login" action="/login" method="post">
  <input type="hidden" name="csrf" value="static-token">
  <input type="text" name="username" placeholder="user">
  <input type="password" name="password">
  <button type="submit" name="go" value="1">Sign in</button>
</form>
<form action="search">
  <input name="username" value="bob">
  <select name="sort"><option value="asc" selected>asc</option><option value="desc">desc</option></select>
  <input type="submit" value="Search">
</form>
</body></html>"""
BRACKET = re.compile(r"\[([^\]]*)\]")


def qs_parse(pairs: list[tuple[str, str]], depth: int = 5) -> dict:
    """Small subset of the npm 'qs' parser: a[b][c]=v, a[]=v, a[0]=v."""
    out: dict = {}
    for key, value in pairs:
        root = key.split("[", 1)[0]
        segs = BRACKET.findall(key[len(root):]) if "[" in key else []
        if len(segs) > depth:  # like qs: the remainder becomes one literal key
            segs = segs[:depth] + ["[" + "][".join(segs[depth:]) + "]"]
        if not root:
            continue
        cur, k = out, root
        for seg in segs:
            nxt = cur.get(k) if isinstance(cur, dict) else (cur[k] if k < len(cur) else None)
            if seg == "" or seg.isdigit():
                if not isinstance(nxt, list):
                    nxt = []
                    cur[k] = nxt
                if seg == "" or int(seg) >= len(nxt):
                    nxt.append(None)
                    idx = len(nxt) - 1
                else:
                    idx = int(seg)
                cur, k = nxt, idx
            else:
                if not isinstance(nxt, dict):
                    nxt = {}
                    cur[k] = nxt
                cur, k = nxt, seg
        if isinstance(cur, list) and isinstance(k, int):
            if cur[k] is None:
                cur[k] = value
        else:
            cur[k] = value
    return out


class Handler(BaseHTTPRequestHandler):
    db = None
    couch: httpx.Client | None = None
    es: httpx.Client | None = None

    def log_message(self, *a):
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html", extra: dict | None = None) -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        if "json" in (self.headers.get("Content-Type") or ""):
            try:
                return json.loads(raw)
            except ValueError:
                return {}
        return qs_parse(parse_qsl(raw, keep_blank_values=True))

    def _page(self, title: str, inner: str) -> str:
        return f"<html><head><title>{title}</title></head><body><h1>{title}</h1>\n{inner}\n<footer>demo</footer></body></html>"

    def _list(self, cursor) -> str:
        names = [d["username"] for d in cursor]
        return f"<p>Found {len(names)} user(s)</p><ul>" + "".join(f"<li>{n}</li>" for n in names) + "</ul>"

    def _owners(self, cursor) -> str:
        names = [d["owner"] for d in cursor]
        return f"<p>{len(names)} profile(s)</p><ul>" + "".join(f"<li>{n}</li>" for n in names) + "</ul>"

    def _route(self, method: str):
        parts = urlsplit(self.path)
        q = qs_parse(parse_qsl(parts.query, keep_blank_values=True))
        users = self.db.users
        try:
            if parts.path in ("/login", "/login2") and method == "POST":
                b = self._body()
                filt = b if parts.path == "/login2" else {"username": b.get("username"), "password": b.get("password")}
                u = users.find_one(filt)
                if u:
                    return self._send(200, self._page("Dashboard", f"<p>Welcome back, {u['username']}!</p>"))
                return self._send(401, self._page("Login", "<p class=err>Invalid credentials</p>"))
            if parts.path == "/search":
                return self._send(200, self._page("Search", self._list(users.find({"username": q.get("username")}))))
            segs = parts.path.split("/")
            if len(segs) == 4 and segs[1] == "users" and segs[3] == "profile":
                where = "this.username == '" + unquote(segs[2]) + "'"
                return self._send(200, self._page("Profile", self._list(users.find({"$where": where}))))
            if len(segs) == 4 and segs[1] == "age" and segs[3] == "users":
                where = "this.age == " + unquote(segs[2])
                return self._send(200, self._page("Users", self._list(users.find({"$where": where}))))
            if parts.path == "/waf":
                if "$" in parts.query:
                    body = "<title>Attention Required! | Cloudflare</title><p>Sorry, you have been blocked</p>"
                    return self._send(403, body, extra={"Server": "cloudflare", "CF-RAY": "8f1c2a3b4c5d6e7f-FRA"})
                return self._send(200, self._page("Search", self._list(users.find({"username": q.get("username")}))))
            if parts.path == "/forms":
                return self._send(200, FORMS_PAGE)
            if parts.path == "/profiles":
                return self._send(200, self._page("Profiles", self._owners(self.db.profiles.find(q))))
            if parts.path == "/api/profiles" and method == "POST":
                return self._send(200, self._page("Profiles", self._owners(self.db.profiles.find(self._body()))))
            if parts.path == "/express":
                return self._send(200, self._page("Users", self._list(users.find(q))))
            if parts.path == "/js":
                where = "this.username == '" + str(q.get("name", "")) + "'"
                return self._send(200, self._page("JS", self._list(users.find({"$where": where}))))
            if parts.path == "/jsnum":
                where = "this.age == " + str(q.get("age", "0"))
                return self._send(200, self._page("JS", self._list(users.find({"$where": where}))))
            if parts.path == "/api/filter" and method == "POST":
                b = self._body()
                docs = list(users.find((b.get("filter") or {}), {"_id": 0, "username": 1}))
                return self._send(200, json.dumps({"ok": True, "count": len(docs)}), "application/json")
            if parts.path == "/blind":
                where = "this.username == '" + str(q.get("name", "")) + "'"
                list(users.find({"$where": where}))
                return self._send(200, self._page("Blind", "<p>Request processed</p>"))
            if parts.path == "/cookie":
                jar = qs_parse(parse_qsl((self.headers.get("Cookie") or "").replace("; ", "&")))
                return self._send(200, self._page("Profile", self._list(users.find({"username": jar.get("user")}))))
            if parts.path.startswith("/couch/") and self.couch:
                if parts.path == "/couch/login" and method == "POST":
                    b = self._body()
                    r = self.couch.post("/nsm_users/_find", json={
                        "selector": {"username": b.get("username"), "password": b.get("password")}, "limit": 1})
                    if r.status_code >= 400:
                        return self._send(500, self._page("Error", f"<pre>{r.text}</pre>"))
                    docs = r.json()["docs"]
                    if docs:
                        return self._send(200, self._page("Dashboard", f"<p>Welcome back, {docs[0]['username']}!</p>"))
                    return self._send(401, self._page("Login", "<p class=err>Invalid credentials</p>"))
                if parts.path == "/couch/find" and method == "POST":
                    r = self.couch.post("/nsm_users/_find", json={"selector": self._body() or {"_id": {"$gt": None}}})
                    if r.status_code >= 400:
                        return self._send(500, self._page("Error", f"<pre>{r.text}</pre>"))
                    return self._send(200, self._page("Search", self._list(r.json()["docs"])))
                if parts.path == "/couch/search":
                    r = self.couch.post("/nsm_users/_find", json={"selector": q or {"_id": {"$gt": None}}})
                    if r.status_code >= 400:
                        return self._send(500, self._page("Error", f"<pre>{r.text}</pre>"))
                    return self._send(200, self._page("Search", self._list(r.json()["docs"])))
            if parts.path.startswith("/es/") and self.es:
                val = str(q.get("q", ""))
                if parts.path == "/es/search":
                    query = {"query_string": {"query": "username:" + val}}
                elif parts.path == "/es/phrase":
                    query = {"query_string": {"query": 'username:"' + val + '"'}}
                else:
                    query = {"term": {"username": val}}
                r = self.es.post("/nsm_users/_search", json={"query": query})
                if r.status_code >= 400:
                    return self._send(500, self._page("Error", f"<pre>{r.text}</pre>"))
                return self._send(200, self._page("Search", self._list(h["_source"] for h in r.json()["hits"]["hits"])))
            if parts.path == "/safe":
                return self._send(200, self._page("Search", self._list(users.find({"username": str(q.get("username"))}))))
            if parts.path == "/dyn":
                stamp = f"<p>Generated {time.time():.6f} nonce {random.getrandbits(128):032x}</p>"
                return self._send(200, self._page("Search", stamp + self._list(users.find({"username": str(q.get("username"))}))))
            return self._send(404, self._page("Not found", ""))
        except pymongo.errors.PyMongoError as exc:
            return self._send(500, self._page("Error", f"<pre>MongoServerError: {exc}</pre>"))

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


def seed(db) -> None:
    db.users.drop()
    db.users.insert_many([dict(u) for u in USERS])
    db.profiles.drop()
    db.profiles.insert_many([dict(p) for p in PROFILES])


def seed_couch(url: str) -> httpx.Client:
    c = httpx.Client(base_url=url, timeout=10)
    c.delete("/nsm_users")
    c.put("/nsm_users").raise_for_status()
    for u in USERS:
        c.put(f"/nsm_users/user:{u['username']}", json=u).raise_for_status()
    return c


def seed_es(url: str) -> httpx.Client:
    c = httpx.Client(base_url=url, timeout=30)
    c.delete("/nsm_users")
    props = {k: {"type": "keyword"} for k in ("username", "password", "role", "email")}
    props["age"] = {"type": "integer"}
    props["bio"] = {"type": "text"}  # analyzed, no keyword subfield
    props["born"] = {"type": "date"}
    props["active"] = {"type": "boolean"}
    # "nick" is left to dynamic mapping: text + nick.keyword
    c.put("/nsm_users", json={"mappings": {"properties": props}}).raise_for_status()
    for u in USERS:
        c.post("/nsm_users/_doc", json={**u, **ES_EXTRA[u["username"]]}).raise_for_status()
    c.post("/nsm_users/_refresh").raise_for_status()
    return c


def serve(port: int, mongo_uri: str, couch: str | None = None, es: str | None = None) -> ThreadingHTTPServer:
    client = pymongo.MongoClient(mongo_uri, serverSelectionTimeoutMS=3000)
    # a subclass per server so several instances can live in one process
    handler = type("BoundHandler", (Handler,), {
        "db": client.nsm_test,
        "couch": seed_couch(couch) if couch else None,
        "es": seed_es(es) if es else None,
    })
    seed(handler.db)
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--mongo", default="mongodb://127.0.0.1:27017")
    ap.add_argument("--couch", help="e.g. http://admin:admin@127.0.0.1:5984")
    ap.add_argument("--es", help="e.g. http://127.0.0.1:9200")
    a = ap.parse_args()
    srv = serve(a.port, a.mongo, a.couch, a.es)
    print(f"vulnapp listening on http://127.0.0.1:{a.port}")
    srv.serve_forever()
