"""Options shared by every module."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Options:
    # request
    url: str | None = None
    method: str | None = None
    data: str | None = None
    request_file: str | None = None
    targets_file: str | None = None
    forms: bool = False
    headers: list[str] = field(default_factory=list)
    cookie: str | None = None
    user_agent: str | None = None
    random_agent: bool = False
    proxy: str | None = None
    timeout: float = 30.0
    delay: float = 0.0
    retries: int = 2
    verify_tls: bool = False
    force_json: bool = False

    # injection
    params: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    level: int = 1
    risk: int = 1
    technique: str = "BET"
    tamper: list[str] = field(default_factory=list)
    skip_waf: bool = False
    time_sec: float = 3

    # comparison overrides
    string: str | None = None
    not_string: str | None = None
    regexp: str | None = None
    code: int | None = None
    text_only: bool = False

    # extraction
    dump: bool = False
    fields: list[str] = field(default_factory=list)
    enum_fields: bool = False
    max_rows: int = 50
    threads: int = 4
    charset: str | None = None

    # general
    batch: bool = False
    verbose: int = 0
    output: str | None = None
    flush_session: bool = False
    no_session: bool = False
    session_dir: str | None = None
