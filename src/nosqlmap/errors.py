"""Error signatures: detect injection side effects and fingerprint the backend."""

from __future__ import annotations

import re

# (backend, pattern)
SIGNATURES: list[tuple[str, re.Pattern]] = [(b, re.compile(p, re.I)) for b, p in [
    ("MongoDB", r"MongoServerError|MongoError|MongoQueryException|MongoDB\\Driver\\Exception|com\.mongodb\.|pymongo\.errors"),
    ("MongoDB", r"unknown (top level )?operator:? \$\w+"),
    ("MongoDB", r"\$regex has to be a string|Regular expression is invalid|\$in needs an array|\$nin needs an array"),
    ("MongoDB", r"JSInterpreterFailure|\$where (is not allowed|cannot be applied)|no (javascript|JS) engine"),
    ("MongoDB", r"BSONTypeError|BSONError|bson\.errors|Cannot use \$\w+ with"),
    ("MongoDB", r"\$expr|\$regexMatch needs|\$toString|FieldPath field names may not"),
    ("Mongoose", r"CastError: Cast to \w+ failed|MongooseError|ObjectParameterError|StrictModeError"),
    ("CouchDB", r'"error":\s*"(bad_request|query_parse_error|invalid_selector|unknown_error)"'),
    ("CouchDB", r"Invalid operator: \$\w+|mango_selector"),
    ("Elasticsearch", r"parsing_exception|search_phase_execution_exception|query_shard_exception"),
    ("Redis", r"ERR (unknown command|wrong number of arguments)|WRONGTYPE"),
    ("Cassandra", r"com\.datastax|SyntaxException: line \d+:\d+|InvalidRequest: Error from server"),
    ("JavaScript", r"SyntaxError: (Unexpected|missing|unterminated|Invalid or unexpected)|ReferenceError: \w+ is not defined|TypeError: .* is not a function"),
    ("PHP", r"Uncaught (MongoDB\\|TypeError)|Warning: .*expects parameter|Array to string conversion"),
    ("Node.js", r"at Object\.<anonymous>|at Module\._compile|node_modules/"),
    ("Python", r"Traceback \(most recent call last\)|TypeError: unhashable type"),
]]


def match(text: str) -> list[tuple[str, str]]:
    """Return (backend, matched text) for every signature found."""
    hits = []
    for backend, pat in SIGNATURES:
        m = pat.search(text)
        if m:
            hits.append((backend, m.group(0)[:120]))
    return hits


def new_errors(text: str, baseline_text: str) -> list[tuple[str, str]]:
    base = {m for _, m in match(baseline_text)}
    return [(b, m) for b, m in match(text) if m not in base]
