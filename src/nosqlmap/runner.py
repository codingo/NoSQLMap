"""Web attack workflow: targets -> detection -> extraction -> report."""

from __future__ import annotations

import dataclasses
import time

from rich.table import Table

from nosqlmap import output, report
from nosqlmap.config import Options
from nosqlmap.detect import Detector, Finding
from nosqlmap.http import Client
from nosqlmap.request import Request, discover_points, from_options, from_raw_file
from nosqlmap.session import NullSession, Session


def _build_request(opts: Options) -> Request:
    if opts.request_file:
        req = from_raw_file(opts.request_file)
        if opts.data is not None or opts.method:
            output.warn("--data/--method are ignored when -r is used")
    else:
        req = from_options(opts.url, opts.method, opts.data, opts.headers, opts.cookie)
    if opts.cookie and opts.request_file:
        req.cookies += from_options("http://x/", cookie=opts.cookie).cookies
    if opts.force_json:
        req = req.as_json()
    return req


def _waf(det: Detector, opts: Options) -> None:
    if opts.skip_waf:
        return
    from nosqlmap import waf
    working = waf.check(det)
    if working and output.ask(f"do you want to use the '{working[0]}' tamper script from now on?", default=True):
        opts.tamper.append(working[0])
        output.info(f"using tamper script(s): {', '.join(opts.tamper)}")


def _detect(client: Client, req: Request, opts: Options, waf_check: bool = True) -> tuple[Detector, list[Finding]]:
    det = Detector(client, req, opts)
    points = discover_points(req, opts.level)
    if opts.params:
        points = [p for p in points if p.name in opts.params or p.path[0] in opts.params]
    if opts.skip:
        points = [p for p in points if p.name not in opts.skip and p.path[0] not in opts.skip]
    if not points:
        output.error("no parameters to test (add some to the URL/--data, mark one with '*', or raise --level)")
        return det, []
    output.info(f"{len(points)} injection point(s): {', '.join(str(p) for p in points)}")
    if not det.calibrate():
        return det, []
    if waf_check:
        _waf(det, opts)
    return det, det.run(points)


def _resume(client: Client, req: Request, opts: Options, session: Session) -> tuple[Detector, list[Finding]] | None:
    state = session.get("detect")
    if not state:
        return None
    if state.get("as_json"):
        req = req.as_json()
    for t in state.get("tamper", []):
        if t not in opts.tamper:
            opts.tamper.append(t)
    det = Detector(client, req, opts)
    det.restore(state)
    client.send(req)  # make sure the target is still there
    output.info(f"resumed {len(det.findings)} finding(s) from session {session.path} "
                f"(use --flush-session to test again)")
    return det, det.findings


def run_target(opts: Options) -> dict:
    """Test one target. Returns a result document (also used for the JSON report)."""
    started = time.time()
    req = _build_request(opts)
    output.info(f"target: {req.method} {req.full_url}")
    client = Client(opts)
    session = NullSession() if opts.no_session else Session.for_request(req, opts.session_dir, opts.flush_session)
    result: dict = {"target": f"{req.method} {req.full_url}", "findings": [], "dump": None, "error": None}
    try:
        resumed = _resume(client, req, opts, session)
        if resumed:
            det, findings = resumed
        else:
            det, findings = _detect(client, req, opts)
            as_json = False
            if not [f for f in findings if f.technique != "error"] and req.body_kind == "form" \
                    and not opts.force_json and opts.level >= 2:
                output.info("retrying with the form body sent as JSON (many APIs accept both)")
                det, findings = _detect(client, req.as_json(), opts, waf_check=False)
                as_json = True
            if findings:
                session.set("detect", {**det.state(), "as_json": as_json, "tamper": opts.tamper})

        result["findings"] = findings
        if not findings:
            output.warn("no injection found. Try --level 2/3, --risk 2, --technique BET, a --tamper, "
                        "or --string/--code if responses are noisy")
        else:
            report.print_findings(findings)
            dump = opts.dump or (any(f.technique != "error" for f in findings)
                                 and output.ask("do you want to extract data?", default=False))
            if dump:
                from nosqlmap import extract
                res = extract.dump(det, findings, opts, session)
                if res:
                    engine, cols, rows = res
                    report.print_rows(cols, rows)
                    result["dump"] = {"engine": engine, "columns": cols, "rows": rows}
    except ConnectionError as exc:
        output.error(str(exc))
        result["error"] = str(exc)
    finally:
        result["requests"] = client.requests
        output.info(f"{client.requests} HTTP requests, {time.time() - started:.1f}s")
        client.close()
        session.close()
    return result


def _targets(opts: Options) -> list[Options]:
    """Expand -m and --forms into one Options per target."""
    from nosqlmap import targets
    if opts.targets_file:
        items = targets.load_file(opts.targets_file)
        output.info(f"loaded {len(items)} target(s) from {opts.targets_file}")
    elif opts.url or opts.request_file:
        items = [targets.Target(opts.url, opts.method, opts.data)] if opts.url else [None]
    else:
        return []
    if opts.forms:
        client = Client(opts)
        try:
            found = []
            for t in items:
                if t is None:
                    output.warn("--forms needs a URL (-u or -m), ignoring it for -r")
                    found.append(None)
                    continue
                found += targets.find_forms(client, t.url)
            items = found
        finally:
            client.close()
    out = []
    for t in items:
        if t is None:  # the -r request itself
            out.append(dataclasses.replace(opts, tamper=list(opts.tamper)))
        else:
            out.append(dataclasses.replace(opts, url=t.url, method=t.method, data=t.data, request_file=None,
                                           tamper=list(opts.tamper)))
    return out


def run_web(opts: Options) -> int:
    started = time.time()
    try:
        jobs = _targets(opts)
    except OSError as exc:
        output.error(f"cannot read targets: {exc}")
        return 2
    if not jobs:
        output.error("nothing to test" + (" (no forms found)" if opts.forms else ""))
        return 1
    results = []
    try:
        for i, job in enumerate(jobs, 1):
            if len(jobs) > 1:
                output.console.rule(f"[bold]target {i}/{len(jobs)}[/bold]")
            results.append(run_target(job))
    except KeyboardInterrupt:
        output.error("user aborted; progress is saved in the session, run the same command again to resume")
        return 130
    finally:
        if results and len(jobs) > 1:
            _summary(results)
        if results and opts.output:
            report.write_json(opts.output, results, time.time() - started)
    if all(r["error"] for r in results):
        return 2
    return 0 if any(r["findings"] for r in results) else 1


def _summary(results: list[dict]) -> None:
    table = Table(title="Summary")
    for col in ("Target", "Vulnerable parameters", "Rows", "Requests"):
        table.add_column(col, overflow="fold")
    for r in results:
        params = sorted({p.name for f in r["findings"] for p in f.points})
        state = "error: " + r["error"] if r["error"] else (", ".join(params) or "-")
        table.add_row(r["target"], state, str(len(r["dump"]["rows"])) if r["dump"] else "-", str(r["requests"]))
    output.console.print(table)
