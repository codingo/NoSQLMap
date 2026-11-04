"""HTTP transport: one place for proxies, retries, delays, timing and tamper."""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass

import httpx

from nosqlmap import output
from nosqlmap.config import Options
from nosqlmap.request import Request
from nosqlmap.tamper import apply_tampers

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
]
DEFAULT_UA = "nosqlmap/1.0 (+https://github.com/codingo/NoSQLMap)"


@dataclass
class Page:
    status: int
    headers: httpx.Headers
    text: str
    elapsed: float
    timed_out: bool = False

    @property
    def location(self) -> str:
        return self.headers.get("location", "")

    @property
    def cookie_names(self) -> frozenset[str]:
        names = set()
        for c in self.headers.get_list("set-cookie"):
            names.add(c.split("=", 1)[0].strip())
        return frozenset(names)


class Client:
    def __init__(self, opts: Options):
        self.opts = opts
        self.requests = 0
        self._lock = threading.Lock()
        ua = opts.user_agent or (random.choice(USER_AGENTS) if opts.random_agent else DEFAULT_UA)
        self.http = httpx.Client(
            proxy=opts.proxy,
            verify=opts.verify_tls,
            follow_redirects=False,
            timeout=opts.timeout,
            headers={"User-Agent": ua},
        )

    def send(self, req: Request, timeout: float | None = None, tampers: list[str] | None = None) -> Page:
        kw = apply_tampers(req.to_httpx(), self.opts.tamper if tampers is None else tampers)
        if self.opts.delay:
            time.sleep(self.opts.delay)
        last_exc: Exception | None = None
        for attempt in range(self.opts.retries + 1):
            start = time.perf_counter()
            try:
                resp = self.http.request(**kw, timeout=timeout or self.opts.timeout)
                elapsed = time.perf_counter() - start
                with self._lock:
                    self.requests += 1
                output.debug(f"{kw['method']} {kw['url']} -> {resp.status_code} ({len(resp.text)} bytes, {elapsed:.2f}s)", 2)
                if self.opts.verbose >= 3 and kw.get("content"):
                    output.debug(f"body: {kw['content']}", 3)
                return Page(resp.status_code, resp.headers, resp.text, elapsed)
            except httpx.TimeoutException:
                with self._lock:
                    self.requests += 1
                return Page(0, httpx.Headers(), "", time.perf_counter() - start, timed_out=True)
            except httpx.HTTPError as exc:
                last_exc = exc
                output.debug(f"connection problem ({exc}), retry {attempt + 1}/{self.opts.retries}")
                time.sleep(0.5 * (attempt + 1))
        raise ConnectionError(f"unable to connect to the target: {last_exc}")

    def close(self) -> None:
        self.http.close()
