"""Request tampering, applied right before a request leaves.

Each tamper takes and returns the httpx request kwargs dict.
"""

from __future__ import annotations

import json
import re
from typing import Callable
from urllib.parse import quote, unquote

TamperFn = Callable[[dict], dict]
TAMPERS: dict[str, tuple[TamperFn, str]] = {}


def tamper(name: str, help_text: str):
    def wrap(fn: TamperFn) -> TamperFn:
        TAMPERS[name] = (fn, help_text)
        return fn
    return wrap


def _is_json(kw: dict) -> bool:
    return "json" in kw["headers"].get("Content-Type", "")


@tamper("unicodedollar", "JSON body: escape '$' as \\u0024 (bypasses naive '$' filters before JSON.parse)")
def unicode_dollar(kw: dict) -> dict:
    if _is_json(kw) and isinstance(kw.get("content"), str):
        kw["content"] = kw["content"].replace("$", "\\u0024")
    return kw


@tamper("urlencodedollar", "query/form: percent-encode '$', '[' and ']'")
def urlencode_dollar(kw: dict) -> dict:
    def enc(s: str) -> str:
        return s.replace("$", "%24").replace("[", "%5B").replace("]", "%5D")
    url = kw["url"]
    if "?" in url:
        base, qs = url.split("?", 1)
        kw["url"] = f"{base}?{enc(qs)}"
    if not _is_json(kw) and isinstance(kw.get("content"), str):
        kw["content"] = enc(kw["content"])
    return kw


@tamper("doubleencode", "query: double URL-encode parameter values")
def double_encode(kw: dict) -> dict:
    url = kw["url"]
    if "?" in url:
        base, qs = url.split("?", 1)
        pairs = []
        for part in qs.split("&"):
            k, _, v = part.partition("=")
            pairs.append(f"{k}={quote(quote(unquote(v), safe=''), safe='')}")
        kw["url"] = f"{base}?{'&'.join(pairs)}"
    return kw


@tamper("space2comment", "replace spaces with /**/ (JavaScript payloads)")
def space2comment(kw: dict) -> dict:
    url = kw["url"]
    if "?" in url:
        base, qs = url.split("?", 1)
        kw["url"] = base + "?" + re.sub(r"(%20|\+)", "/**/", qs)
    if isinstance(kw.get("content"), str):
        kw["content"] = re.sub(r"(%20|\+)", "/**/", kw["content"]) if not _is_json(kw) else kw["content"].replace(" ", "/**/")
    return kw


@tamper("jsoncookie", "send object payloads in cookies as Express cookie-parser 'j:{...}' JSON")
def json_cookie(kw: dict) -> dict:
    cookie = kw["headers"].get("Cookie")
    if not cookie:
        return kw
    groups: dict[str, dict] = {}
    plain = []
    for part in cookie.split("; "):
        k, _, v = part.partition("=")
        m = re.match(r"^([^\[]+)\[([^\]]+)\]$", k)
        if m:
            groups.setdefault(m.group(1), {})[m.group(2)] = v
        else:
            plain.append(part)
    for name, obj in groups.items():
        plain.append(f"{name}={quote('j:' + json.dumps(obj), safe=':')}")
    kw["headers"]["Cookie"] = "; ".join(plain)
    return kw


def apply_tampers(kw: dict, names: list[str]) -> dict:
    for n in names:
        kw = TAMPERS[n][0](kw)
    return kw
