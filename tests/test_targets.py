import httpx

from nosqlmap.http import Page
from nosqlmap.targets import load_file, parse_forms
from nosqlmap.waf import identify


def test_load_file(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("# comment\n\nhttp://a/x?id=1\nPOST http://a/login u=1&p=2\nput http://a/item/1* {\"a\":1}\n")
    t = load_file(str(f))
    assert [(x.method, x.url, x.data) for x in t] == [
        (None, "http://a/x?id=1", None), ("POST", "http://a/login", "u=1&p=2"),
        ("PUT", "http://a/item/1*", '{"a":1}')]


def test_parse_forms():
    html = """
    <form action="/login" method="POST"><input type=hidden name=csrf value=t>
      <input name=user><input type=password name=pw><input type=checkbox name=remember>
      <input type=checkbox name=terms value=yes checked><button name=go value=1>Go</button></form>
    <form action="find?x=1"><select name=s><option value=a>a<option value=b selected>b</select>
      <textarea name=q>hi</textarea><input type=email name=mail></form>
    <form><input type=submit value=empty></form>"""
    t = parse_forms(html, "http://h/app/page")
    assert len(t) == 2
    assert (t[0].method, t[0].url) == ("POST", "http://h/login")
    assert t[0].data == "csrf=t&user=test&pw=test&terms=yes&go=1"
    assert t[1].method == "GET" and t[1].data is None
    assert t[1].url == "http://h/app/find?x=1&s=b&q=hi&mail=test%40example.com"


def _page(status, headers=None, text="", cookies=()):
    h = httpx.Headers(headers or {})
    for c in cookies:
        h = httpx.Headers(list(h.multi_items()) + [("set-cookie", c)])
    return Page(status, h, text, 0.01)


def test_waf_identify():
    assert identify(_page(403, {"server": "cloudflare", "cf-ray": "x"})) == ["Cloudflare"]
    assert identify(_page(403, text="<h1>The requested URL was rejected. Please consult with your administrator.")) \
        == ["F5 BIG-IP ASM"]
    assert identify(_page(200, cookies=["incap_ses_1=abc; path=/"])) == ["Imperva Incapsula"]
    assert identify(_page(200, text="Request blocked.")) == []  # body signatures only count on block codes
