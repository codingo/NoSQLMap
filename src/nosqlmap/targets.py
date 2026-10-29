"""Target sources besides -u/-r: a list file (-m) and HTML forms (--forms)."""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin

from nosqlmap import output

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}

# defaults for empty fields, so anchors have a realistic original value
FILL = {"email": "test@example.com", "number": "1", "tel": "1234567", "url": "http://example.com/",
        "date": "2024-01-01", "password": "test"}


@dataclass
class Target:
    url: str
    method: str | None = None
    data: str | None = None
    source: str = ""

    def __str__(self) -> str:
        return f"{self.method or 'GET'} {self.url}" + (f" [{self.data}]" if self.data else "")


def load_file(path: str) -> list[Target]:
    """One target per line: `URL`, or `METHOD URL [BODY]`. Blank lines and # comments are skipped."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if parts[0].upper() in METHODS and len(parts) > 1:
                out.append(Target(parts[1], parts[0].upper(), parts[2] if len(parts) > 2 else None, f"{path}:{n}"))
            else:
                out.append(Target(parts[0], None, None, f"{path}:{n}"))
    return out


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._form: dict | None = None
        self._select: dict | None = None
        self._textarea: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "enctype": a.get("enctype", ""), "fields": [], "submit": None}
            self.forms.append(self._form)
        if self._form is None:
            return
        if tag == "input":
            name, typ = a.get("name"), a.get("type", "text").lower()
            if not name or typ in ("file", "image", "reset", "button"):
                return
            if typ == "submit":
                if self._form["submit"] is None:
                    self._form["submit"] = (name, a.get("value", ""))
                return
            if typ in ("checkbox", "radio") and "checked" not in a:
                return
            self._form["fields"].append((name, a.get("value") or FILL.get(typ, "test" if typ == "text" else "")))
        elif tag == "button" and a.get("name") and a.get("type", "submit").lower() == "submit":
            if self._form["submit"] is None:
                self._form["submit"] = (a["name"], a.get("value", ""))
        elif tag == "select" and a.get("name"):
            self._select = {"name": a["name"], "value": None, "first": None}
        elif tag == "option" and self._select is not None:
            if self._select["first"] is None:
                self._select["first"] = a.get("value", "")
            if "selected" in a:
                self._select["value"] = a.get("value", "")
        elif tag == "textarea" and a.get("name"):
            self._textarea = {"name": a["name"], "text": ""}

    def handle_data(self, data):
        if self._textarea is not None:
            self._textarea["text"] += data

    def handle_endtag(self, tag):
        if self._form is None:
            return
        if tag == "select" and self._select is not None:
            s = self._select
            self._form["fields"].append((s["name"], s["value"] if s["value"] is not None else (s["first"] or "")))
            self._select = None
        elif tag == "textarea" and self._textarea is not None:
            self._form["fields"].append((self._textarea["name"], self._textarea["text"] or "test"))
            self._textarea = None
        elif tag == "form":
            self._form = None


def parse_forms(html: str, page_url: str) -> list[Target]:
    p = _FormParser()
    p.feed(html)
    out = []
    for f in p.forms:
        fields = list(f["fields"])
        if f["submit"]:
            fields.append(f["submit"])
        if not fields:
            continue
        action = urljoin(page_url, f["action"] or page_url)
        if "multipart" in f["enctype"]:
            output.warn(f"form at {action} is multipart/form-data; it will be tested as url-encoded")
        body = urlencode(fields)
        if f["method"] == "GET":
            sep = "&" if "?" in action else "?"
            out.append(Target(f"{action}{sep}{body}", "GET", None, f"form on {page_url}"))
        else:
            out.append(Target(action, "POST", body, f"form on {page_url}"))
    return out


def find_forms(client, url: str) -> list[Target]:
    from nosqlmap.request import from_options
    page = client.send(from_options(url))
    if page.timed_out or page.status >= 400:
        output.warn(f"could not fetch {url} for form parsing (HTTP {page.status})")
        return []
    forms = parse_forms(page.text, url)
    output.info(f"found {len(forms)} form(s) on {url}")
    return forms
