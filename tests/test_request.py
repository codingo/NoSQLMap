from nosqlmap.compare import Comparator
from nosqlmap.http import Page
from nosqlmap.request import Payload, discover_points, flatten_brackets, from_options, render
import httpx


def test_flatten_brackets():
    assert flatten_brackets("u", {"$ne": "x"}) == [("u[$ne]", "x")]
    assert flatten_brackets("u", {"$nin": ["a", "b"]}) == [("u[$nin][]", "a"), ("u[$nin][]", "b")]
    assert flatten_brackets("$expr", {"$eq": [1, 1]}) == [("$expr[$eq][]", "1"), ("$expr[$eq][]", "1")]


def test_render_query_and_sibling():
    req = from_options("http://h/p?a=1&b=2")
    pts = discover_points(req)
    r = render(req, [(pts[0], Payload(value={"$ne": "z"}, sibling={"$where": "1"}))])
    assert r.query == [("a[$ne]", "z"), ("b", "2"), ("$where", "1")]


def test_render_json_nested():
    req = from_options("http://h/", data='{"f":{"u":"x"},"n":1}')
    pts = discover_points(req)
    assert [p.name for p in pts] == ["f.u", "n"]
    r = render(req, [(pts[0], Payload(value={"$gt": ""}, sibling={"$expr": True}))])
    assert r.json_body == {"f": {"u": {"$gt": ""}, "$expr": True}, "n": 1}


def test_marker_limits_points():
    req = from_options("http://h/p?a=1&b=2*")
    pts = discover_points(req)
    assert [(p.name, p.original) for p in pts] == [("b", "2")]


def test_raw_request(tmp_path):
    from nosqlmap.request import from_raw_file
    f = tmp_path / "req.txt"
    f.write_text("POST /login?x=1 HTTP/1.1\r\nHost: t.local\r\nCookie: s=abc\r\n"
                 "Content-Type: application/json\r\n\r\n{\"u\":\"a\"}")
    req = from_raw_file(str(f))
    assert req.url == "http://t.local/login" and req.query == [("x", "1")]
    assert req.cookies == [("s", "abc")] and req.json_body == {"u": "a"}


def _page(text, status=200):
    return Page(status, httpx.Headers(), text, 0.01)


def test_dynamic_content_masked():
    cmp = Comparator()
    pages = [_page(f"<p>Hello</p><p>nonce {n}</p><p>t=1729{n}</p>") for n in ("a1b2c3d4e5f6", "ffee11223344")]
    cmp.learn(pages)
    assert cmp.same(pages[0], _page("<p>Hello</p><p>nonce 0123456789ab</p><p>t=1729999</p>"))
    assert not cmp.same(pages[0], _page("<p>Goodbye</p><p>nonce 0123456789ab</p><p>t=17299</p>"))


def test_path_marker():
    req = from_options("http://h/api/users/42*/profile?x=1")
    pts = discover_points(req)
    assert [(p.location, p.name, p.original) for p in pts] == [("path", "#3", "42")]
    assert req.full_url == "http://h/api/users/42/profile?x=1"  # baseline drops the marker
    r = render(req, [(pts[0], Payload(value="1 || a/b"))])
    assert r.full_url == "http://h/api/users/1%20%7C%7C%20a%2Fb/profile?x=1"
    assert not pts[0].can_object and not pts[0].can_sibling
