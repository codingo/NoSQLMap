"""Web attack workflow: target -> detection -> extraction -> report."""

from __future__ import annotations

import time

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


def _detect(client: Client, req: Request, opts: Options) -> tuple[Detector, list[Finding]]:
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
    return det, det.run(points)


def _resume(client: Client, req: Request, opts: Options, session: Session) -> tuple[Detector, list[Finding]] | None:
    state = session.get("detect")
    if not state:
        return None
    if state.get("as_json"):
        req = req.as_json()
    det = Detector(client, req, opts)
    det.restore(state)
    client.send(req)  # make sure the target is still there
    output.info(f"resumed {len(det.findings)} finding(s) from session {session.path} "
                f"(use --flush-session to test again)")
    return det, det.findings


def run_web(opts: Options) -> int:
    started = time.time()
    req = _build_request(opts)
    output.info(f"target: {req.method} {req.full_url}")
    client = Client(opts)
    session = NullSession() if opts.no_session else Session.for_request(req, opts.session_dir, opts.flush_session)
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
                det, findings = _detect(client, req.as_json(), opts)
                as_json = True
            if findings:
                session.set("detect", {**det.state(), "as_json": as_json})

        dump_doc = None
        if not findings:
            output.warn("no injection found. Try --level 2/3, --risk 2, --technique BET, a --tamper, "
                        "or --string/--code if responses are noisy")
        else:
            report.print_findings(findings)
            if not opts.dump and any(f.technique != "error" for f in findings):
                opts.dump = output.ask("do you want to extract data?", default=False)
            if opts.dump:
                from nosqlmap import extract
                res = extract.dump(det, findings, opts, session)
                if res:
                    engine, cols, rows = res
                    report.print_rows(cols, rows)
                    dump_doc = {"engine": engine, "columns": cols, "rows": rows}
        if opts.output:
            report.write_json(opts.output, req.full_url, findings, dump_doc, client.requests)
        output.info(f"{client.requests} HTTP requests, {time.time() - started:.1f}s")
        return 0 if findings else 1
    except ConnectionError as exc:
        output.error(str(exc))
        return 2
    except KeyboardInterrupt:
        output.error("user aborted; progress is saved in the session, run the same command again to resume")
        return 130
    finally:
        client.close()
        session.close()
