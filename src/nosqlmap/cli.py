"""Command line interface."""

from __future__ import annotations

from typing import List, Optional

import typer

from nosqlmap import __version__, output

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich",
                  help="NoSQLMap - automated NoSQL injection and database takeover tool.")
db_app = typer.Typer(no_args_is_help=True, help="Attack a database server directly.")
app.add_typer(db_app, name="db")

BANNER = rf"""[bold cyan]
 _  _     ___  ___  _    __  __
| \| |___/ __|/ _ \| |  |  \/  |__ _ _ __
| .` / _ \__ \ (_) | |__| |\/| / _` | '_ \
|_|\_\___/___/\__\_\____|_|  |_\__,_| .__/
                                    |_|   [/bold cyan][dim]v{__version__}[/dim]
"""
LEGAL = ("[dim]Usage of NoSQLMap for attacking targets without prior mutual consent is illegal. "
         "It is the end user's responsibility to obey all applicable laws.[/dim]\n")


def _split(values: Optional[List[str]]) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def _version(value: bool):
    if value:
        output.console.print(f"nosqlmap {__version__}")
        raise typer.Exit()


@app.callback()
def main(version: bool = typer.Option(False, "--version", callback=_version, is_eager=True, help="Show version.")):
    pass


@app.command()
def web(
    url: Optional[str] = typer.Option(None, "-u", "--url", help="Target URL, e.g. 'http://host/page?id=1'"),
    request_file: Optional[str] = typer.Option(None, "-r", help="Load a raw HTTP request from a file (Burp/ZAP)."),
    targets_file: Optional[str] = typer.Option(None, "-m", help="File with one target per line: URL or 'METHOD URL [BODY]'."),
    forms: bool = typer.Option(False, "--forms", help="Parse and test the HTML forms on the target page(s)."),
    data: Optional[str] = typer.Option(None, "--data", help="Request body (form 'a=1&b=2' or JSON)."),
    method: Optional[str] = typer.Option(None, "--method", help="Force HTTP method."),
    header: Optional[List[str]] = typer.Option(None, "-H", "--header", help="Extra header 'Name: value' (repeatable)."),
    cookie: Optional[str] = typer.Option(None, "--cookie", help="Cookie header value."),
    user_agent: Optional[str] = typer.Option(None, "-A", "--user-agent"),
    random_agent: bool = typer.Option(False, "--random-agent", help="Use a random browser User-Agent."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Proxy URL, e.g. http://127.0.0.1:8080"),
    timeout: float = typer.Option(30.0, "--timeout", help="Seconds before a request times out."),
    delay: float = typer.Option(0.0, "--delay", help="Seconds to wait between requests."),
    retries: int = typer.Option(2, "--retries"),
    verify_tls: bool = typer.Option(False, "--verify-tls", help="Verify TLS certificates."),
    param: Optional[List[str]] = typer.Option(None, "-p", help="Only test these parameter(s)."),
    skip: Optional[List[str]] = typer.Option(None, "--skip", help="Skip these parameter(s)."),
    level: int = typer.Option(1, "--level", min=1, max=5, help="1: query/body  2: +cookies, JSON content-type switch  3: +headers"),
    risk: int = typer.Option(1, "--risk", min=1, max=3, help="2: +time-based (server-side JS sleeps)"),
    technique: str = typer.Option("BET", "--technique", help="B=boolean E=error T=time"),
    time_sec: float = typer.Option(3.0, "--time-sec", help="Delay used to detect time-based injection "
                                                           "(extraction tunes it down automatically)."),
    tamper: Optional[List[str]] = typer.Option(None, "--tamper", help="Tamper script(s); see --list-tampers."),
    skip_waf: bool = typer.Option(False, "--skip-waf", help="Skip the WAF/IPS probe."),
    list_tampers: bool = typer.Option(False, "--list-tampers"),
    force_json: bool = typer.Option(False, "--json", help="Send the form body as JSON."),
    string: Optional[str] = typer.Option(None, "--string", help="String present only in TRUE responses."),
    not_string: Optional[str] = typer.Option(None, "--not-string", help="String present only in FALSE responses."),
    regexp: Optional[str] = typer.Option(None, "--regexp", help="Regex matching only TRUE responses."),
    code: Optional[int] = typer.Option(None, "--code", help="HTTP code of TRUE responses."),
    text_only: bool = typer.Option(False, "--text-only", help="Compare visible text only."),
    dump: bool = typer.Option(False, "--dump", help="Extract documents after detection."),
    fields: Optional[List[str]] = typer.Option(None, "--fields", help="Fields to extract (default: discover)."),
    max_rows: int = typer.Option(50, "--max-rows"),
    threads: int = typer.Option(4, "--threads", min=1, max=32),
    batch: bool = typer.Option(False, "--batch", help="Never ask, use defaults."),
    flush_session: bool = typer.Option(False, "--flush-session", help="Forget saved findings and progress."),
    no_session: bool = typer.Option(False, "--no-session", help="Do not read or write the session file."),
    session_dir: Optional[str] = typer.Option(None, "--session-dir", help="Where session files live."),
    output_file: Optional[str] = typer.Option(None, "-o", "--output", help="Write a JSON report."),
    verbose: int = typer.Option(0, "-v", count=True, help="Verbosity (-v, -vv, -vvv)."),
):
    """Detect and exploit NoSQL injection in a web application."""
    from nosqlmap.tamper import TAMPERS

    if list_tampers:
        for name, (_, help_text) in TAMPERS.items():
            output.console.print(f"[bold]{name:16}[/bold] {help_text}")
        raise typer.Exit()
    if not url and not request_file and not targets_file:
        output.error("provide a target with -u, -r or -m")
        raise typer.Exit(2)
    tampers = _split(tamper)
    for t in tampers:
        if t not in TAMPERS:
            output.error(f"unknown tamper '{t}'")
            raise typer.Exit(2)

    from nosqlmap.config import Options
    opts = Options(url=url, method=method, data=data, request_file=request_file, targets_file=targets_file,
                   forms=forms, skip_waf=skip_waf, headers=header or [],
                   cookie=cookie, user_agent=user_agent, random_agent=random_agent, proxy=proxy, timeout=timeout,
                   delay=delay, retries=retries, verify_tls=verify_tls, force_json=force_json, params=_split(param),
                   skip=_split(skip), level=level, risk=risk, technique=technique.upper(), tamper=tampers,
                   time_sec=time_sec, string=string, not_string=not_string, regexp=regexp, code=code,
                   text_only=text_only, dump=dump, fields=_split(fields), max_rows=max_rows, threads=threads,
                   batch=batch, verbose=verbose, output=output_file, flush_session=flush_session,
                   no_session=no_session, session_dir=session_dir)
    output.configure(verbose, batch)
    output.console.print(BANNER + LEGAL)
    from nosqlmap.runner import run_web
    raise typer.Exit(run_web(opts))


@db_app.command("mongo")
def db_mongo(
    host: str = typer.Argument(..., help="MongoDB host"),
    port: int = typer.Option(27017, "--port"),
    username: Optional[str] = typer.Option(None, "--user"),
    password: Optional[str] = typer.Option(None, "--password"),
    auth_source: str = typer.Option("admin", "--auth-source"),
    users: bool = typer.Option(True, "--users/--no-users", help="List users and password hashes."),
    gridfs: bool = typer.Option(False, "--gridfs", help="Enumerate GridFS buckets."),
    dump_dir: Optional[str] = typer.Option(None, "--dump", help="Dump collections as JSON into this directory."),
    limit: int = typer.Option(1000, "--limit", help="Max documents per collection when dumping."),
    dbs: Optional[List[str]] = typer.Option(None, "--db", help="Restrict to database(s)."),
    collections: Optional[List[str]] = typer.Option(None, "--collection"),
    steal: Optional[str] = typer.Option(None, "--steal", help="Copy databases to this MongoDB URI."),
    crack: bool = typer.Option(False, "--crack", help="Crack recovered password hashes."),
    wordlist: Optional[str] = typer.Option(None, "--wordlist"),
    charset: Optional[str] = typer.Option(None, "--charset", help="Brute-force charset (e.g. 'lower,digits')."),
    max_len: Optional[int] = typer.Option(None, "--max-len"),
    timeout: float = typer.Option(5.0, "--timeout"),
    output_file: Optional[str] = typer.Option(None, "-o", "--output", help="Write results as JSON."),
    verbose: int = typer.Option(0, "-v", count=True),
):
    """Unauthenticated access checks, enumeration, dumping and hash cracking for MongoDB."""
    output.configure(verbose)
    output.console.print(BANNER + LEGAL)
    from nosqlmap.db import mongo
    mongo.run(host, port=port, username=username, password=password, auth_source=auth_source, timeout=timeout,
              users=users, gridfs_enum=gridfs, dump_dir=dump_dir, limit=limit, dbs=_split(dbs) or None,
              collections=_split(collections) or None, steal_uri=steal, crack_hashes=crack, wordlist=wordlist,
              charset=charset, max_len=max_len, json_out=output_file)


@db_app.command("couch")
def db_couch(
    host: str = typer.Argument(..., help="CouchDB host"),
    port: int = typer.Option(5984, "--port"),
    https: bool = typer.Option(False, "--https"),
    username: Optional[str] = typer.Option(None, "--user"),
    password: Optional[str] = typer.Option(None, "--password"),
    dump_dir: Optional[str] = typer.Option(None, "--dump", help="Dump databases as JSON into this directory."),
    limit: int = typer.Option(1000, "--limit"),
    dbs: Optional[List[str]] = typer.Option(None, "--db"),
    crack: bool = typer.Option(False, "--crack"),
    wordlist: Optional[str] = typer.Option(None, "--wordlist"),
    charset: Optional[str] = typer.Option(None, "--charset"),
    max_len: Optional[int] = typer.Option(None, "--max-len"),
    timeout: float = typer.Option(5.0, "--timeout"),
    output_file: Optional[str] = typer.Option(None, "-o", "--output"),
    verbose: int = typer.Option(0, "-v", count=True),
):
    """Admin-party / unauthenticated checks, enumeration, dumping and hash cracking for CouchDB."""
    output.configure(verbose)
    output.console.print(BANNER + LEGAL)
    from nosqlmap.db import couch
    couch.run(host, port=port, scheme="https" if https else "http", username=username, password=password,
              timeout=timeout, dump_dir=dump_dir, limit=limit, dbs=_split(dbs) or None, crack_hashes=crack,
              wordlist=wordlist, charset=charset, max_len=max_len, json_out=output_file)


@db_app.command("service")
def db_service(
    service: str = typer.Argument(..., help="redis | elastic | memcached"),
    host: str = typer.Argument(...),
    port: Optional[int] = typer.Option(None, "--port"),
    timeout: float = typer.Option(5.0, "--timeout"),
):
    """Quick unauthenticated access check for Redis, Elasticsearch or Memcached."""
    output.console.print(BANNER + LEGAL)
    from nosqlmap.db import services
    services.run(service, host, port=port, timeout=timeout)


@app.command()
def scan(
    targets: List[str] = typer.Argument(..., help="Hosts, CIDRs (10.0.0.0/24) or ranges."),
    service: Optional[List[str]] = typer.Option(None, "-s", "--service",
                                                help="mongo, couch, redis, elastic, memcached (optionally name:port)."),
    concurrency: int = typer.Option(200, "--concurrency"),
    timeout: float = typer.Option(3.0, "--timeout"),
    output_file: Optional[str] = typer.Option(None, "-o", "--output"),
    verbose: int = typer.Option(0, "-v", count=True),
):
    """Scan networks for exposed NoSQL services and check them for unauthenticated access."""
    output.configure(verbose)
    output.console.print(BANNER + LEGAL)
    from nosqlmap import scan as scanner
    scanner.run(targets, services_spec=_split(service) or None, concurrency=concurrency, timeout=timeout,
                json_out=output_file)


if __name__ == "__main__":
    app()
