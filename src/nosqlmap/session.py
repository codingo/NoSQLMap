"""Session store: findings, oracle state and extraction progress, so scans can resume.

One SQLite file per target, keyed by method + URL + parameter names (not values):
  $XDG_DATA_HOME/nosqlmap/sessions/<host>/<hash>.sqlite
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

import httpx

from nosqlmap import output
from nosqlmap.http import Page
from nosqlmap.payloads import Ctx, test_by_id
from nosqlmap.request import Payload, Point, Request


def default_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return Path(base) / "nosqlmap" / "sessions"


def target_key(req: Request) -> str:
    names = [k for k, _ in req.query] + [k for k, _ in req.form]
    if req.body_kind == "json":
        names.append(json.dumps(_shape(req.json_body), sort_keys=True))
    sig = f"{req.method} {req.url} {req.body_kind} {sorted(names)}"
    return hashlib.sha1(sig.encode()).hexdigest()[:16]


def _shape(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _shape(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_shape(v) for v in obj]
    return None


class Session:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self.db.commit()

    @classmethod
    def for_request(cls, req: Request, directory: str | None = None, flush: bool = False) -> "Session":
        host = httpx.URL(req.url).host or "local"
        path = Path(directory) if directory else default_dir()
        s = cls(path / host / f"{target_key(req)}.sqlite")
        if flush:
            s.flush()
        return s

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self.db.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (key, json.dumps(value)))
            self.db.commit()

    def delete_prefix(self, prefix: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM kv WHERE k LIKE ? ESCAPE '\\'",
                            (prefix.replace("%", "\\%").replace("_", "\\_") + "%",))
            self.db.commit()

    def flush(self) -> None:
        self.delete_prefix("")
        output.info(f"session flushed ({self.path})")

    def close(self) -> None:
        self.db.close()


class NullSession(Session):
    """Used when sessions are disabled; remembers nothing."""

    def __init__(self):
        self.path = Path(os.devnull)

    def get(self, key, default=None):
        return default

    def set(self, key, value):
        pass

    def delete_prefix(self, prefix):
        pass

    def close(self):
        pass


# ------------------------------------------------------------ serialization

def page_to(p: Page | None) -> dict | None:
    if p is None:
        return None
    return {"status": p.status, "headers": list(p.headers.multi_items()), "text": p.text,
            "elapsed": p.elapsed, "timed_out": p.timed_out}


def page_from(d: dict | None) -> Page | None:
    if d is None:
        return None
    return Page(d["status"], httpx.Headers(d["headers"]), d["text"], d["elapsed"], d["timed_out"])


def point_to(p: Point) -> dict:
    return {"location": p.location, "path": list(p.path), "original": p.original}


def point_from(d: dict) -> Point:
    return Point(d["location"], tuple(d["path"]), d["original"])


def inj_to(inj) -> list:
    return [[point_to(p), {"value": pl.value, "sibling": pl.sibling, "keep": pl.keep_value}] for p, pl in inj]


def inj_from(data) -> list:
    return [(point_from(p), Payload(value=pl["value"], sibling=pl["sibling"], keep_value=pl["keep"])) for p, pl in data]


def finding_to(f) -> dict:
    return {
        "points": [point_to(p) for p in f.points], "test": f.test.id if f.test else None,
        "technique": f.technique, "title": f.title, "ctx": vars(f.ctx),
        "true_inj": inj_to(f.true_inj), "false_inj": inj_to(f.false_inj), "companions": inj_to(f.companions),
        "true_page": page_to(f.true_page), "false_page": page_to(f.false_page),
        "backend": f.backend, "evidence": f.evidence,
    }


def finding_from(d: dict, req: Request):
    from nosqlmap.detect import Finding
    return Finding(points=[point_from(p) for p in d["points"]], test=test_by_id(d["test"]) if d["test"] else None,
                   technique=d["technique"], title=d["title"], ctx=Ctx(**d["ctx"]),
                   true_inj=inj_from(d["true_inj"]), false_inj=inj_from(d["false_inj"]),
                   companions=inj_from(d["companions"]), true_page=page_from(d["true_page"]),
                   false_page=page_from(d["false_page"]), backend=d["backend"], evidence=d["evidence"], request=req)
