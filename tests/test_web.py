"""Integration tests against tests/vulnapp.py on a real MongoDB.

Needs a MongoDB at $NSM_MONGO (default mongodb://127.0.0.1:27017), e.g.
    docker run -d --rm -p 27017:27017 mongo:8.0
Optional backends (tests skip when unreachable):
    $NSM_MONGO_NOJS  MongoDB started with --noscripting   (default mongodb://127.0.0.1:27019)
    $NSM_COUCH       CouchDB with admin credentials       (default http://admin:admin@127.0.0.1:5984)
    $NSM_ES          Elasticsearch, security disabled     (default http://127.0.0.1:9200)
"""

from __future__ import annotations

import json
import os
import threading

import httpx
import pymongo
import pytest

from nosqlmap import extract, output
from nosqlmap.config import Options
from nosqlmap.detect import Detector
from nosqlmap.http import Client
from nosqlmap.request import discover_points, from_options
from nosqlmap.session import Session

MONGO = os.environ.get("NSM_MONGO", "mongodb://127.0.0.1:27017")
MONGO_NOJS = os.environ.get("NSM_MONGO_NOJS", "mongodb://127.0.0.1:27019")
COUCH = os.environ.get("NSM_COUCH", "http://admin:admin@127.0.0.1:5984")
ES = os.environ.get("NSM_ES", "http://127.0.0.1:9200")


def _mongo_up(uri: str) -> bool:
    try:
        pymongo.MongoClient(uri, serverSelectionTimeoutMS=1000).admin.command("ping")
        return True
    except pymongo.errors.PyMongoError:
        return False


def _http_up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=2).status_code < 500
    except httpx.HTTPError:
        return False


HAVE_COUCH, HAVE_ES = _http_up(COUCH), _http_up(ES)
if os.environ.get("NSM_REQUIRE_ALL"):  # CI: every backend must be there, never silently skip
    missing = [n for n, ok in (("MongoDB", _mongo_up(MONGO)), ("MongoDB --noscripting", _mongo_up(MONGO_NOJS)),
                               ("CouchDB", HAVE_COUCH), ("Elasticsearch", HAVE_ES)) if not ok]
    if missing:
        raise RuntimeError(f"NSM_REQUIRE_ALL is set but these backends are unreachable: {', '.join(missing)}")
pytestmark = pytest.mark.skipif(not _mongo_up(MONGO), reason="MongoDB not reachable")
needs_couch = pytest.mark.skipif(not HAVE_COUCH, reason="CouchDB not reachable")
needs_es = pytest.mark.skipif(not HAVE_ES, reason="Elasticsearch not reachable")


def _start(mongo: str, couch: str | None = None, es: str | None = None) -> tuple:
    import vulnapp
    srv = vulnapp.serve(0, mongo, couch, es)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    output.configure(0, batch=True)
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture(scope="module")
def base():
    srv, url = _start(MONGO, COUCH if HAVE_COUCH else None, ES if HAVE_ES else None)
    yield url
    srv.shutdown()


@pytest.fixture(scope="module")
def nojs():
    if not _mongo_up(MONGO_NOJS):
        pytest.skip("MongoDB with --noscripting not reachable")
    srv, url = _start(MONGO_NOJS)
    yield url
    srv.shutdown()


def scan(url: str, data: str | None = None, cookie: str | None = None, dump: bool = False,
         session: Session | None = None, **kw):
    opts = Options(url=url, data=data, cookie=cookie, batch=True, **kw)
    req = from_options(url, None, data, [], cookie)
    client = Client(opts)
    det = Detector(client, req, opts)
    assert det.calibrate()
    findings = det.run(discover_points(req, opts.level))
    rows = None
    if dump and findings:
        res = extract.dump(det, findings, opts, session)
        rows = res and res[2]
    client.close()
    return findings, rows


def ids_of(findings):
    return {f.test.id for f in findings if f.test}


@pytest.mark.parametrize("path", ["/safe?username=test", "/dyn?username=test"])
def test_no_false_positives(base, path):
    findings, _ = scan(base + path, level=2, risk=2, time_sec=1)
    assert findings == []


def test_query_operator_regex_dump(base):
    findings, rows = scan(base + "/search?username=test", dump=True)
    assert "op-ne" in ids_of(findings)
    assert sorted(r["username"] for r in rows) == ["admin", "alice", "bob"]


def test_login_bypass_form_pairs(base):
    findings, rows = scan(base + "/login", data="username=x&password=y", dump=True)
    assert any(len(f.points) == 2 for f in findings)
    assert {(r["username"], r["password"]) for r in rows} >= {("admin", "S3cr3t!Pass"), ("bob", "hunter2")}


def test_json_expr_full_dump(base):
    findings, rows = scan(base + "/login2", data='{"username":"x","password":"y"}', dump=True)
    assert "expr" in ids_of(findings)
    admin = next(r for r in rows if r["username"] == "admin")
    assert admin["password"] == "S3cr3t!Pass" and admin["age"] == "41" and admin["role"] == "admin"


def test_query_expr_with_where_fields(base):
    findings, rows = scan(base + "/express?username=test", dump=True, max_rows=1)
    assert {"expr", "where"} <= ids_of(findings)
    assert set(rows[0]) >= {"_id", "username", "password", "email"}


def test_js_string_concat_dump(base):
    findings, rows = scan(base + "/js?name=test", dump=True, max_rows=1, fields=["username", "password"])
    assert "js-ors" in ids_of(findings)
    assert rows[0]["username"] in ("admin", "alice", "bob") and rows[0]["password"]


def test_js_numeric(base):
    findings, _ = scan(base + "/jsnum?age=5")
    assert "js-orn" in ids_of(findings)


def test_nested_json(base):
    findings, _ = scan(base + "/api/filter", data='{"filter":{"username":"x"}}')
    assert findings and findings[0].points[0].name == "filter.username"


def test_cookie(base):
    findings, _ = scan(base + "/cookie", cookie="user=x; theme=dark", level=2)
    assert any(f.points[0].location == "cookie" for f in findings)


@pytest.mark.parametrize("path,test_id", [("/users/test*/profile", "js-ors"), ("/age/5*/users", "js-orn")])
def test_uri_path_injection(base, path, test_id):
    findings, rows = scan(base + path, dump=True, max_rows=1, fields=["username", "password"])
    assert test_id in ids_of(findings) and findings[0].points[0].location == "path"
    assert rows[0]["username"] in ("admin", "alice", "bob") and rows[0]["password"]


def _run(tmp_path, **kw) -> list[dict]:
    from nosqlmap.runner import run_web
    out = tmp_path / "report.json"
    run_web(Options(batch=True, no_session=True, output=str(out), **kw))
    return json.loads(out.read_text())["targets"]


def test_forms_minimized_combined(base, tmp_path):
    res = _run(tmp_path, url=base + "/forms", forms=True, dump=True)
    login = next(r for r in res if r["target"].startswith("POST"))
    combined = [f for f in login["findings"] if len(f["points"]) > 1]
    assert combined and {p["name"] for p in combined[0]["points"]} == {"username", "password"}  # not csrf/go
    assert {(r["username"], r["password"]) for r in login["dump"]["rows"]} >= {("admin", "S3cr3t!Pass")}


def test_targets_file(base, tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text(f"{base}/search?username=x\n{base}/safe?username=x\nPOST {base}/login username=a&password=b\n"
                 "http://127.0.0.1:1/down?x=1\n")
    res = _run(tmp_path, targets_file=str(f), retries=0)
    assert [bool(r["findings"]) for r in res] == [True, False, True, False]
    assert res[3]["error"] and not res[0]["error"]


def test_waf_detected_and_bypassed(base, tmp_path):
    res = _run(tmp_path, url=base + "/waf?username=x", dump=True)
    assert res[0]["findings"] and len(res[0]["dump"]["rows"]) == 3


def test_waf_skipped_finds_nothing(base, tmp_path):
    assert not _run(tmp_path, url=base + "/waf?username=x", skip_waf=True)[0]["findings"]


def test_time_based(base):
    findings, _ = scan(base + "/blind?name=test", risk=2, time_sec=1, technique="T")
    assert any(f.technique == "time" for f in findings)


def test_time_based_dump_tuned(base):
    findings, rows = scan(base + "/blind?name=test", risk=2, time_sec=1, technique="T", dump=True,
                          max_rows=1, fields=["username"])
    assert rows[0]["username"] in ("admin", "alice", "bob")


def test_session_resume(base, tmp_path):
    from nosqlmap.runner import run_web
    url = base + "/search?username=test"
    opts = dict(url=url, batch=True, dump=True, session_dir=str(tmp_path), output=str(tmp_path / "r1.json"))
    assert run_web(Options(**opts)) == 0
    first = json.loads((tmp_path / "r1.json").read_text())["targets"][0]
    opts["output"] = str(tmp_path / "r2.json")
    assert run_web(Options(**opts)) == 0
    second = json.loads((tmp_path / "r2.json").read_text())["targets"][0]
    assert second["dump"]["rows"] == first["dump"]["rows"]
    assert second["requests"] <= 3  # liveness check + engine probe; rows come from the session


def test_expr_keys_without_javascript(nojs):
    findings, rows = scan(nojs + "/express?username=test", dump=True, max_rows=1)
    assert "where" not in ids_of(findings) and "expr" in ids_of(findings)
    assert list(rows[0]) == ["_id", "username", "password", "role", "age", "email"]
    assert rows[0]["age"] in ("41", "29", "35")


@needs_couch
def test_couch_login_pairs(base):
    findings, rows = scan(base + "/couch/login", data="username=x&password=y", dump=True)
    assert {(r["username"], r["password"]) for r in rows} == {("admin", "S3cr3t!Pass"), ("alice", "alice123"),
                                                              ("bob", "hunter2")}


@needs_couch
def test_couch_field_engine(base):
    findings, rows = scan(base + "/couch/search?username=x", dump=True, max_rows=1)
    assert "field-id" in ids_of(findings)
    assert rows[0]["_id"].startswith("user:") and rows[0]["password"]


@needs_es
@pytest.mark.parametrize("path,test_id", [("/es/search?q=x", "lucene-or"), ("/es/phrase?q=x", "lucene-quoted")])
def test_elasticsearch_lucene(base, path, test_id):
    findings, rows = scan(base + path, dump=True)
    assert test_id in ids_of(findings)
    admin = next(r for r in rows if r["username"] == "admin")
    assert admin["password"] == "S3cr3t!Pass" and admin["age"] == "41"


def _profiles(rows):
    return {r["owner"]: r for r in rows}


def test_heterogeneous_nested_json(base):
    _, rows = scan(base + "/api/profiles", data='{"owner":"x"}', dump=True)
    p = _profiles(rows)
    assert json.loads(p["admin"]["address"]) == {"city": "Tashkent", "zip": "100000"}
    assert json.loads(p["admin"]["tags"]) == ["ops", "dev"] and p["admin"]["level"] == "9"
    assert p["alice"]["phone"] == "+998901234567" and "address" not in p["alice"]
    assert json.loads(p["bob"]["address"])["geo"] == {"lat": 39.65, "lng": 66.96}
    assert p["bob"]["active"] == "true" and p["bob"]["joined"].startswith("2024-01-15T09:30")


def test_heterogeneous_nested_query_without_js(nojs):
    findings, rows = scan(nojs + "/profiles?owner=x", dump=True)
    assert "where" not in ids_of(findings)
    p = _profiles(rows)
    assert json.loads(p["admin"]["tags"]) == ["ops", "dev"]
    assert json.loads(p["bob"]["address"])["city"] == "Samarkand"
    assert set(p["alice"]) == {"_id", "owner", "phone", "tags"}


@needs_couch
def test_couch_numbers_via_json_twin(base):
    _, rows = scan(base + "/couch/find", data="username=x", dump=True, max_rows=1)
    assert rows[0]["age"] in ("41", "29", "35")


@needs_es
def test_elasticsearch_types(base):
    _, rows = scan(base + "/es/search?q=x", dump=True)
    admin = next(r for r in rows if r["username"] == "admin")
    assert admin["nick"] == "The Boss"                       # text field read through nick.keyword
    assert admin["born"] == "1984-03-02T08:00:00.000Z"       # date
    assert admin["active"] == "true"                         # boolean
    assert admin["bio"] == "~platform owner and security lead"  # analyzed text, order recovered


@needs_es
def test_elasticsearch_safe(base):
    findings, _ = scan(base + "/es/safe?q=x", level=2)
    assert findings == []
