"""Detection engine: runs boolean, error and time techniques per injection point."""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field

from nosqlmap import errors, output
from nosqlmap.compare import Comparator, TimeOracle
from nosqlmap.config import Options
from nosqlmap.http import Client, Page
from nosqlmap.payloads import (BOOL_TESTS, ERROR_PROBES, TIME_TESTS, BoolTest, Ctx)
from nosqlmap.request import Payload, Point, Request, render

Injection = list[tuple[Point, Payload]]


@dataclass
class Finding:
    points: list[Point]
    test: BoolTest | None
    technique: str  # boolean | error | time
    title: str
    ctx: Ctx
    true_inj: Injection = field(default_factory=list)
    false_inj: Injection = field(default_factory=list)
    companions: Injection = field(default_factory=list)  # always-on injections (e.g. wildcard on other params)
    true_page: Page | None = None
    false_page: Page | None = None
    backend: str | None = None
    evidence: str = ""
    request: Request | None = None

    @property
    def engine(self) -> str | None:
        return self.test.engine if self.test else None

    @property
    def where(self) -> str:
        return ", ".join(str(p) for p in self.points)

    def to_dict(self) -> dict:
        return {
            "points": [{"location": p.location, "name": p.name} for p in self.points],
            "technique": self.technique,
            "title": self.title,
            "test": self.test.id if self.test else None,
            "true_payload": [f"{p.name}={pl.describe()}" for p, pl in self.true_inj],
            "false_payload": [f"{p.name}={pl.describe()}" for p, pl in self.false_inj],
            "backend": self.backend,
            "evidence": self.evidence,
        }


class Detector:
    def __init__(self, client: Client, req: Request, opts: Options):
        self.client = client
        self.req = req
        self.opts = opts
        self.cmp = Comparator(text_only=opts.text_only, string=opts.string, not_string=opts.not_string,
                              regexp=opts.regexp, code=opts.code)
        self.baseline: Page | None = None
        self.samples: list[float] = []
        self.findings: list[Finding] = []
        self.monitor = None  # waf.Monitor, set after calibration

    # ------------------------------------------------------------ plumbing

    def send(self, inj: Injection, timeout: float | None = None) -> Page:
        page = self.client.send(render(self.req, inj), timeout=timeout)
        if self.monitor is not None:
            self.monitor.observe(page)
        return page

    def calibrate(self) -> bool:
        output.info("testing connection to the target URL")
        pages = [self.send([]) for _ in range(3)]
        if all(p.timed_out for p in pages):
            output.error("target timed out")
            return False
        self.baseline = pages[0]
        from nosqlmap.waf import Monitor
        self.monitor = Monitor(pages[0].status)
        self.samples = [p.elapsed for p in pages]
        if pages[0].status >= 500:
            output.warn(f"target responded with HTTP {pages[0].status} to the original request")
        stable = all(self.cmp.ratio(pages[0], p) == 1.0 for p in pages[1:])
        if stable:
            output.info("target URL content is stable")
        else:
            self.cmp.learn(pages)
            if all(self.cmp.same(pages[0], p) for p in pages[1:]):
                output.info(f"target URL content is dynamic, masked {len(self.cmp.dynamic_shapes)} dynamic token shape(s)")
            else:
                output.warn("target URL content is heavily dynamic; consider --string/--regexp/--text-only")
        for p in pages:
            for backend, msg in errors.match(p.text):
                output.debug(f"baseline already contains {backend} error text: {msg}")
        return True

    def _random_inj(self, points: list[Point], ctx: Ctx) -> Injection:
        return [(p, Payload(value=ctx.num if ctx.numeric else ctx.rand)) for p in points]

    def _applicable(self, t, point: Point) -> bool:
        if t.level > self.opts.level or t.risk > self.opts.risk:
            return False
        if t.requires == "object":
            return point.can_object
        if t.requires == "sibling":
            return point.can_sibling
        return True

    # ------------------------------------------------------------ boolean

    def _check_pair(self, test: BoolTest, points: list[Point], anchor_inj: Injection | None,
                    base: Injection) -> Finding | None:
        """base: injections that stay fixed (e.g. wildcard); anchor_inj: what the anchor page is."""
        def build(ctx: Ctx) -> tuple[Injection, Injection]:
            t = base + [(p, test.true(ctx if i == 0 else Ctx.new(p.original))) for i, p in enumerate(points)]
            f = base + [(p, test.false(ctx if i == 0 else Ctx.new(p.original))) for i, p in enumerate(points)]
            return t, f

        ctx = Ctx.new(points[0].original)
        t_inj, f_inj = build(ctx)
        t_page, f_page = self.send(t_inj), self.send(f_inj)
        if self.cmp.same(t_page, f_page):
            return None
        if test.anchor == "random":
            anchor = self.send(anchor_inj if anchor_inj is not None else base + self._random_inj(points, ctx))
            if not self.cmp.same(f_page, anchor) or self.cmp.same(t_page, anchor):
                output.debug(f"{test.id}: TRUE/FALSE differ but FALSE does not match the random-value page")
                return None
        else:
            anchor = self.send(base) if base else self.baseline
            if not self.cmp.same(t_page, anchor) or self.cmp.same(f_page, anchor):
                output.debug(f"{test.id}: TRUE/FALSE differ but TRUE does not match the original page")
                return None
        # stability + reproduction with fresh random values
        if not self.cmp.same(self.send(t_inj), t_page):
            output.debug(f"{test.id}: TRUE response is not stable")
            return None
        ctx2 = Ctx.new(points[0].original)
        t2, f2 = build(ctx2)
        if not (self.cmp.same(self.send(t2), t_page) and self.cmp.same(self.send(f2), f_page)):
            output.debug(f"{test.id}: could not reproduce with fresh values")
            return None
        return Finding(points=list(points), test=test, technique="boolean", title=test.title, ctx=ctx,
                       true_inj=t_inj, false_inj=f_inj, companions=base, true_page=t_page, false_page=f_page,
                       request=self.req)

    def _boolean(self, point: Point, sibling_done: set) -> list[Finding]:
        found: list[Finding] = []
        kinds_done: set[str] = set()
        for test in BOOL_TESTS:
            if test.kind in kinds_done or not self._applicable(test, point):
                continue
            if test.requires == "sibling":
                key = (point.location, point.path[:-1] if point.location == "json" else ())
                if (key, test.id) in sibling_done:
                    continue
                sibling_done.add((key, test.id))
            output.debug(f"testing '{test.title}' on {point}")
            f = self._check_pair(test, [point], None, [])
            if f is None and test.requires == "sibling":
                f = self._sibling_with_wildcard(test, point, found)
            if f:
                output.success(f"{point} appears to be vulnerable: {test.title}")
                found.append(f)
                kinds_done.add(test.kind)
        return found

    def _sibling_with_wildcard(self, test: BoolTest, point: Point, found: list[Finding]) -> Finding | None:
        """Retry a top-level operator while the point itself matches everything."""
        wild = self._wildcard_for(point, found)
        if wild is None:
            return None
        f = self._check_pair(test, [point], None, wild)
        if f:
            f.true_inj = [x for x in f.true_inj if x[1].sibling]
            f.false_inj = [x for x in f.false_inj if x[1].sibling]
        return f

    def _wildcard_for(self, point: Point, found: list[Finding]) -> Injection | None:
        for f in found + self.findings:
            if f.technique == "boolean" and f.test and f.test.kind == "operator" and point in f.points:
                return [(p, f.test.true(Ctx.new(p.original))) for p in f.points] + f.companions
        return None

    def _combined(self, points: list[Point]) -> list[Finding]:
        """Inject every object-capable parameter at once (typical login bypass), then drop the
        parameters that do not matter (csrf tokens, submit buttons...) so they are not blamed."""
        obj = [p for p in points if p.can_object]
        if len(obj) < 2:
            return []
        out: list[Finding] = []
        for test in BOOL_TESTS:
            if test.kind != "operator" or not self._applicable(test, obj[0]):
                continue
            output.debug(f"testing '{test.title}' on {len(obj)} parameters at once")
            f = self._check_pair(test, obj, None, [])
            if not f:
                continue
            if not out and len(obj) > 2:
                obj, f = self._minimize(test, obj, f)
            f.title = f"{test.title}, parameters combined"
            output.success(f"parameters {', '.join(p.name for p in obj)} are vulnerable together: {test.title}")
            out.append(f)
            if test.engine == "regex" or any(x.engine == "regex" for x in out):
                break
        return out

    def _minimize(self, test: BoolTest, pts: list[Point], f: Finding) -> tuple[list[Point], Finding]:
        keep = list(pts)
        for p in pts:
            if len(keep) <= 2:
                break
            trial = [x for x in keep if x != p]
            g = self._check_pair(test, trial, None, [])
            if g:
                output.debug(f"{p} is not needed for the combined injection")
                keep, f = trial, g
        return keep, f

    # ------------------------------------------------------------- errors

    def _errors(self, point: Point) -> list[Finding]:
        out = []
        for probe in ERROR_PROBES:
            if not self._applicable(probe, point):
                continue
            ctx = Ctx.new(point.original)
            inj = [(point, probe.build(ctx))]
            page = self.send(inj)
            hits = errors.new_errors(page.text, self.baseline.text)
            if hits:
                backend, msg = hits[0]
                output.success(f"{point}: {probe.title} triggered a {backend} error: {msg!r}")
                out.append(Finding(points=[point], test=None, technique="error", title=f"error-based ({probe.title})",
                                   ctx=ctx, true_inj=inj, backend=backend, evidence=msg, request=self.req))
                break
        return out

    # --------------------------------------------------------------- time

    def time_oracle(self) -> TimeOracle:
        return TimeOracle(self.samples, float(self.opts.time_sec))

    def _time(self, point: Point, sibling_done: set) -> list[Finding]:
        out = []
        while len(self.samples) < 5:
            self.samples.append(self.send([]).elapsed)
        oracle = self.time_oracle()
        timeout = self.opts.time_sec * 3 + max(self.samples) + 2
        for test in TIME_TESTS:
            if not self._applicable(test, point):
                continue
            if test.requires == "sibling":
                key = (point.location, point.path[:-1] if point.location == "json" else (), test.id)
                if key in sibling_done:
                    continue
                sibling_done.add(key)
            ctx = Ctx.new(point.original, ms=int(self.opts.time_sec * 1000))
            wild = self._wildcard_for(point, []) or []
            t_inj = wild + [(point, test.true(ctx))]
            f_inj = wild + [(point, test.false(ctx))]
            output.debug(f"testing '{test.title}' on {point} (threshold {oracle.threshold:.2f}s)")
            p1 = self.send(t_inj, timeout=timeout)
            if not oracle(p1):
                continue
            p2 = self.send(f_inj, timeout=timeout)
            if oracle(p2):
                continue
            p3 = self.send(wild + [(point, test.true(ctx))], timeout=timeout)  # fresh sleep guard name
            if not oracle(p3):
                continue
            output.success(f"{point} appears to be vulnerable: {test.title} "
                           f"({p1.elapsed:.1f}s/{p3.elapsed:.1f}s vs {p2.elapsed:.1f}s)")
            out.append(Finding(points=[point], test=test, technique="time", title=test.title, ctx=ctx,
                               true_inj=t_inj, false_inj=f_inj, companions=wild, request=self.req,
                               evidence=f"delay {statistics.fmean([p1.elapsed, p3.elapsed]):.2f}s"))
            break
        return out

    # ------------------------------------------------------------ session

    def state(self) -> dict:
        from nosqlmap.session import finding_to, page_to
        return {"findings": [finding_to(f) for f in self.findings], "dynamic": sorted(self.cmp.dynamic_shapes),
                "samples": self.samples, "baseline": page_to(self.baseline)}

    def restore(self, state: dict) -> None:
        from nosqlmap.session import finding_from, page_from
        self.cmp.dynamic_shapes = set(state["dynamic"])
        self.samples = state["samples"]
        self.baseline = page_from(state["baseline"])
        self.findings = [finding_from(d, self.req) for d in state["findings"]]
        from nosqlmap.waf import Monitor
        self.monitor = Monitor(self.baseline.status)

    # ---------------------------------------------------------------- run

    def run(self, points: list[Point]) -> list[Finding]:
        tech = self.opts.technique.upper()
        sibling_done: set = set()
        for point in points:
            output.info(f"testing {point}")
            found: list[Finding] = []
            if "B" in tech:
                found += self._boolean(point, sibling_done)
            if "E" in tech and not found:
                found += self._errors(point)
            self.findings += found
        if "B" in tech and not any(f.test and f.test.kind == "operator" for f in self.findings):
            combined = self._combined(points)
            self.findings += combined
            if combined:  # top-level operators may only work once everything else matches
                for point in points:
                    if point.can_sibling:
                        for test in BOOL_TESTS:
                            if test.requires == "sibling" and self._applicable(test, point) \
                                    and not any(f.test is test for f in self.findings):
                                f = self._sibling_with_wildcard(test, point, combined)
                                if f:
                                    output.success(f"{point} appears to be vulnerable: {test.title}")
                                    self.findings.append(f)
                        break
        if "T" in tech:
            if self.opts.risk < 2:
                output.debug("time-based tests need --risk 2")
            else:
                for point in points:
                    if not any(point in f.points and f.technique == "boolean" for f in self.findings):
                        self.findings += self._time(point, sibling_done)
        return self.findings
