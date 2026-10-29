"""Target request model, injection point discovery and payload rendering."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

MARKER = "*"
OBJECT_LOCATIONS = ("query", "form", "json", "cookie")
COOKIE_SAFE = "!#$%&'()*+-./:<=>?@[]^_`{|}~"


@dataclass
class Request:
    method: str
    url: str  # scheme://host/path, no query string
    query: list[tuple[str, str]] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[tuple[str, str]] = field(default_factory=list)
    body_kind: str = "none"  # none | form | json | raw
    form: list[tuple[str, str]] = field(default_factory=list)
    json_body: Any = None
    raw_body: str | None = None

    def clone(self) -> "Request":
        return copy.deepcopy(self)

    @property
    def full_url(self) -> str:
        url = self.url.replace(MARKER, "")  # unused path markers
        if not self.query:
            return url
        return f"{url}?{urlencode(self.query, safe='$[]')}"

    def to_httpx(self) -> dict:
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("content-length", "cookie", "host")}
        kw: dict[str, Any] = {"method": self.method, "url": self.full_url, "headers": headers}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={quote(v, safe=COOKIE_SAFE)}" for k, v in self.cookies)
        for k, v in list(headers.items()):
            if not v.isascii():
                headers[k] = quote(v, safe=COOKIE_SAFE + " ;,")
        if self.body_kind == "form":
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            kw["content"] = urlencode(self.form, safe="$[]")
        elif self.body_kind == "json":
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            headers["Content-Type"] = "application/json"
            kw["headers"] = headers
            kw["content"] = json.dumps(self.json_body)
        elif self.body_kind == "raw" and self.raw_body is not None:
            kw["content"] = self.raw_body
        return kw

    def as_json(self) -> "Request":
        """Return a copy whose form body is sent as JSON instead."""
        r = self.clone()
        if r.body_kind == "form":
            r.json_body = {k: v for k, v in r.form}
            r.form = []
            r.body_kind = "json"
        return r


# ---------------------------------------------------------------- parsing

def _parse_body(req: Request, data: str, content_type: str | None) -> None:
    stripped = data.strip()
    if (content_type and "json" in content_type) or stripped[:1] in ("{", "["):
        try:
            req.json_body = json.loads(stripped)
            req.body_kind = "json"
            return
        except ValueError:
            pass
    if content_type and "x-www-form-urlencoded" not in content_type and "=" not in data:
        req.body_kind, req.raw_body = "raw", data
        return
    req.form = parse_qsl(data, keep_blank_values=True)
    req.body_kind = "form"


def _parse_cookie(value: str) -> list[tuple[str, str]]:
    out = []
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.append((k.strip(), v.strip()))
    return out


def from_options(url: str, method: str | None = None, data: str | None = None,
                 headers: list[str] | None = None, cookie: str | None = None) -> Request:
    parts = urlsplit(url if "://" in url else f"http://{url}")
    base = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    req = Request(method=(method or ("POST" if data else "GET")).upper(), url=base,
                  query=parse_qsl(parts.query, keep_blank_values=True))
    for h in headers or []:
        if ":" in h:
            k, v = h.split(":", 1)
            req.headers[k.strip()] = v.strip()
    if cookie:
        req.cookies = _parse_cookie(cookie)
    if data is not None:
        ctype = next((v for k, v in req.headers.items() if k.lower() == "content-type"), None)
        _parse_body(req, data, ctype)
    return req


def from_raw_file(path: str, scheme: str = "http") -> Request:
    """Parse a raw HTTP request as saved by Burp / ZAP."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read().replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    method, target, *_ = lines[0].split(" ")
    headers: dict[str, str] = {}
    cookie = None
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k.strip().lower() == "cookie":
            cookie = v.strip()
        else:
            headers[k.strip()] = v.strip()
    host = next((v for k, v in headers.items() if k.lower() == "host"), "")
    url = target if target.startswith("http") else f"{scheme}://{host}{target}"
    hdrs = [f"{k}: {v}" for k, v in headers.items()]
    return from_options(url, method, body.rstrip("\n") if body.strip() else None, hdrs, cookie)


# ------------------------------------------------------- injection points

@dataclass(frozen=True)
class Point:
    location: str  # query | form | json | cookie | header
    path: tuple  # (name,) or JSON path of keys / indexes
    original: Any = None

    @property
    def name(self) -> str:
        if self.location == "path":
            return f"#{self.path[0]}"
        if self.location == "json":
            return ".".join(str(p) for p in self.path)
        return str(self.path[0])

    @property
    def can_object(self) -> bool:
        return self.location in OBJECT_LOCATIONS

    @property
    def can_sibling(self) -> bool:
        return self.location in ("query", "form", "json")

    def __str__(self) -> str:
        if self.location == "path":
            return f"URI path segment {self.name} ('{self.original}')"
        return f"{self.location.upper()} parameter '{self.name}'"


def _json_points(obj: Any, path: tuple = ()) -> list[Point]:
    pts: list[Point] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            pts += _json_points(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            pts += _json_points(v, path + (i,))
    elif path:
        pts.append(Point("json", path, obj))
    return pts


SKIP_HEADERS = {"host", "content-length", "content-type", "accept", "accept-encoding", "connection"}


def discover_points(req: Request, level: int = 1) -> list[Point]:
    pts = [Point("query", (k,), v) for k, v in req.query]
    if req.body_kind == "form":
        pts += [Point("form", (k,), v) for k, v in req.form]
    elif req.body_kind == "json":
        pts += _json_points(req.json_body)
    if level >= 2:
        pts += [Point("cookie", (k,), v) for k, v in req.cookies]
    if level >= 3:
        pts += [Point("header", (k,), v) for k, v in req.headers.items() if k.lower() not in SKIP_HEADERS]
        if not any(k.lower() == "user-agent" for k in req.headers):
            pts.append(Point("header", ("User-Agent",), "Mozilla/5.0"))
    marked = [p for p in pts if isinstance(p.original, str) and p.original.endswith(MARKER)]
    path_marked = [Point("path", (i,), unquote(seg.replace(MARKER, "")))
                   for i, seg in enumerate(urlsplit(req.url).path.split("/")) if MARKER in seg]
    if marked or path_marked:
        pts = path_marked + [Point(p.location, p.path, p.original[:-1]) for p in marked]
    return pts


# ------------------------------------------------------ payload rendering

@dataclass(frozen=True)
class Payload:
    """What to put at an injection point.

    value:   replaces the point's value. A str is sent as-is, a dict becomes an
             operator object (bracket syntax in query/form/cookie, real JSON in json).
    sibling: extra top-level keys added next to the point (e.g. {"$where": "..."}).
    """

    value: Any = None
    sibling: dict | None = None
    keep_value: bool = False

    def describe(self) -> str:
        parts = []
        if not self.keep_value:
            parts.append(json.dumps(self.value, ensure_ascii=False) if not isinstance(self.value, str) else self.value)
        if self.sibling:
            parts.append(json.dumps(self.sibling, ensure_ascii=False))
        return " + ".join(parts)


def flatten_brackets(name: str, value: Any) -> list[tuple[str, str]]:
    """{"$ne": "x"} -> [("name[$ne]", "x")], lists -> name[]=..."""
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            out += flatten_brackets(f"{name}[{k}]", v)
        return out
    if isinstance(value, list):
        if all(not isinstance(v, (dict, list)) for v in value):
            return [(f"{name}[]", _scalar(v)) for v in value]
        out = []
        for i, v in enumerate(value):
            out += flatten_brackets(f"{name}[{i}]", v)
        return out
    return [(name, _scalar(value))]


def _scalar(v: Any) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return ""
    return str(v)


def _replace_pairs(pairs: list[tuple[str, str]], name: str, value: Any, keep: bool) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    done = False
    for k, v in pairs:
        if k == name and not done:
            done = True
            if keep:
                out.append((k, v))
            elif isinstance(value, (dict, list)):
                out += flatten_brackets(k, value)
            else:
                out.append((k, _scalar(value)))
        else:
            out.append((k, v))
    return out


def _json_set(obj: Any, path: tuple, value: Any) -> None:
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = value


def _json_parent(obj: Any, path: tuple) -> Any:
    for p in path[:-1]:
        obj = obj[p]
    return obj


def render(req: Request, injections: list[tuple[Point, Payload]]) -> Request:
    """Apply payloads to a copy of the request."""
    r = req.clone()
    for point, pl in injections:
        loc, name = point.location, point.path[0]
        if loc == "query":
            r.query = _replace_pairs(r.query, name, pl.value, pl.keep_value)
            for k, v in (pl.sibling or {}).items():
                r.query += flatten_brackets(k, v)
        elif loc == "form":
            r.form = _replace_pairs(r.form, name, pl.value, pl.keep_value)
            for k, v in (pl.sibling or {}).items():
                r.form += flatten_brackets(k, v)
        elif loc == "cookie":
            r.cookies = _replace_pairs(r.cookies, name, pl.value, pl.keep_value)
        elif loc == "header":
            if not pl.keep_value:
                r.headers[name] = _scalar(pl.value)
        elif loc == "path":
            if not pl.keep_value:
                parts = urlsplit(r.url)
                segs = parts.path.split("/")
                segs[name] = quote(_scalar(pl.value), safe="")
                r.url = urlunsplit((parts.scheme, parts.netloc, "/".join(segs), "", ""))
        elif loc == "json":
            if not pl.keep_value:
                _json_set(r.json_body, point.path, pl.value)
            if pl.sibling:
                parent = _json_parent(r.json_body, point.path)
                if isinstance(parent, dict):
                    parent.update(pl.sibling)
    return r
