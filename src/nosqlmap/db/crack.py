"""Offline cracking of NoSQL credential hashes.

A *hash record* is a plain dict with a ``type`` key and the fields that type needs:

``mongodb-cr``     user, hash (hex md5 of ``user:mongo:pass``)
``scram-sha-1``    user, salt (b64), iterations, stored_key (b64), server_key (b64, optional)
``scram-sha-256``  same fields as scram-sha-1
``couch-simple``   salt, hash (hex sha1 of ``pass + salt``)
``couch-pbkdf2``   salt, iterations, hash (hex derived_key), prf (``sha`` or ``sha256``)

Use :func:`records_from_mongo_user` / :func:`record_from_couch_user` to build
records from what the database returns.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import stringprep
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from nosqlmap import output

HashRecord = dict[str, Any]

CHARSETS = {
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digits": "0123456789",
    "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "all": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "!@#$%^&*()-_+={}[]|~`':;<>,.?/",
}

DEFAULT_MAX_LEN = 4
# Refuse brute force jobs larger than this many candidates unless forced.
MAX_BRUTE_CANDIDATES = 50_000_000


# --- SASLprep (RFC 4013) ----------------------------------------------------

def saslprep(data: str) -> str:
    """RFC 4013 SASLprep, as MongoDB applies it to SCRAM-SHA-256 passwords."""
    mapped = "".join(
        " " if stringprep.in_table_c12(c) else c
        for c in data
        if not stringprep.in_table_b1(c)
    )
    norm = unicodedata.normalize("NFKC", mapped)
    if not norm:
        return ""
    prohibited = (
        stringprep.in_table_c12, stringprep.in_table_c21_c22, stringprep.in_table_c3,
        stringprep.in_table_c4, stringprep.in_table_c5, stringprep.in_table_c6,
        stringprep.in_table_c7, stringprep.in_table_c8, stringprep.in_table_c9,
        stringprep.in_table_a1,
    )
    for c in norm:
        if any(check(c) for check in prohibited):
            raise ValueError(f"SASLprep: prohibited character {c!r}")
    if any(stringprep.in_table_d1(c) for c in norm):
        if not (stringprep.in_table_d1(norm[0]) and stringprep.in_table_d1(norm[-1])):
            raise ValueError("SASLprep: bidi string must start and end with RandALCat")
        if any(stringprep.in_table_d2(c) for c in norm):
            raise ValueError("SASLprep: RandALCat and LCat mixed")
    return norm


# --- hash functions ---------------------------------------------------------

def mongo_cr_hash(user: str, password: str) -> str:
    return hashlib.md5(f"{user}:mongo:{password}".encode()).hexdigest()


def scram_keys(mechanism: str, user: str, password: str, salt: bytes,
               iterations: int) -> tuple[bytes, bytes]:
    """Return (storedKey, serverKey) for a MongoDB SCRAM credential."""
    if mechanism == "scram-sha-1":
        algo, secret = "sha1", mongo_cr_hash(user, password).encode()
    elif mechanism == "scram-sha-256":
        algo, secret = "sha256", saslprep(password).encode()
    else:
        raise ValueError(f"unknown SCRAM mechanism {mechanism}")
    salted = hashlib.pbkdf2_hmac(algo, secret, salt, iterations)
    client_key = hmac.digest(salted, b"Client Key", algo)
    stored_key = hashlib.new(algo, client_key).digest()
    server_key = hmac.digest(salted, b"Server Key", algo)
    return stored_key, server_key


def couch_simple_hash(password: str, salt: str) -> str:
    return hashlib.sha1((password + salt).encode()).hexdigest()


def couch_pbkdf2_hash(password: str, salt: str, iterations: int, prf: str = "sha") -> str:
    algo = "sha256" if prf == "sha256" else "sha1"
    dklen = hashlib.new(algo).digest_size
    return hashlib.pbkdf2_hmac(algo, password.encode(), salt.encode(), iterations, dklen).hex()


# --- verification -----------------------------------------------------------

def make_verifier(record: HashRecord) -> Callable[[str], bool]:
    """Build a fast ``candidate -> bool`` check with all per-record work done once."""
    kind = record["type"]
    if kind == "mongodb-cr":
        user, target = record["user"], record["hash"].lower()
        return lambda pw: mongo_cr_hash(user, pw) == target
    if kind in ("scram-sha-1", "scram-sha-256"):
        user = record["user"]
        salt = base64.b64decode(record["salt"])
        iters = int(record["iterations"])
        stored = base64.b64decode(record["stored_key"])
        server = base64.b64decode(record["server_key"]) if record.get("server_key") else None

        def check(pw: str) -> bool:
            try:
                sk, srv = scram_keys(kind, user, pw, salt, iters)
            except ValueError:  # SASLprep rejects the candidate
                return False
            return hmac.compare_digest(sk, stored) and (server is None or hmac.compare_digest(srv, server))
        return check
    if kind == "couch-simple":
        salt, target = record["salt"], record["hash"].lower()
        return lambda pw: couch_simple_hash(pw, salt) == target
    if kind == "couch-pbkdf2":
        salt, target = record["salt"], record["hash"].lower()
        iters, prf = int(record.get("iterations", 10)), record.get("prf", "sha")
        return lambda pw: couch_pbkdf2_hash(pw, salt, iters, prf) == target
    raise ValueError(f"unsupported hash type {kind!r}")


def verify(record: HashRecord, password: str) -> bool:
    return make_verifier(record)(password)


# --- candidate generators ---------------------------------------------------

def wordlist_candidates(path: str | Path) -> Iterator[str]:
    """Stream candidates from a wordlist, one per line, without loading it all."""
    with open(path, "rb") as fh:
        for raw in fh:
            word = raw.rstrip(b"\r\n")
            if word:
                yield word.decode("utf-8", errors="ignore")


def brute_candidates(charset: str, max_len: int, min_len: int = 1) -> Iterator[str]:
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def brute_size(charset: str, max_len: int, min_len: int = 1) -> int:
    return sum(len(charset) ** n for n in range(min_len, max_len + 1))


def resolve_charset(charset: str) -> str:
    """Accept a named set (``lower``, ``alnum``...), a ``+``-joined combo, or literal chars."""
    if all(part in CHARSETS for part in charset.split("+")):
        chars = "".join(CHARSETS[p] for p in charset.split("+"))
    else:
        chars = charset
    return "".join(dict.fromkeys(chars))  # dedupe, keep order


def attack(record: HashRecord, candidates: Iterable[str]) -> str | None:
    check = make_verifier(record)
    for count, pw in enumerate(candidates, 1):
        if check(pw):
            output.debug(f"cracked after {count} candidates")
            return pw
    return None


def crack(hash_record: HashRecord, wordlist: str | Path | None = None,
          charset: str | None = None, max_len: int | None = None,
          force: bool = False) -> str | None:
    """Try the wordlist first, then brute force if a charset or max_len is given."""
    if wordlist:
        found = attack(hash_record, wordlist_candidates(wordlist))
        if found is not None:
            return found
    if charset or max_len:
        chars = resolve_charset(charset or "lower+digits")
        length = max_len or DEFAULT_MAX_LEN
        size = brute_size(chars, length)
        if size > MAX_BRUTE_CANDIDATES and not force:
            output.warn(f"brute force space is {size:,} candidates (> {MAX_BRUTE_CANDIDATES:,}); "
                        "lower --max-len / charset or pass force=True")
            return None
        return attack(hash_record, brute_candidates(chars, length))
    return None


# --- record builders --------------------------------------------------------

def records_from_mongo_user(user_doc: dict[str, Any]) -> list[HashRecord]:
    """Hash records from an ``admin.system.users`` / ``usersInfo`` document.

    Returns the cheapest-to-crack record first (MONGODB-CR, then SCRAM-SHA-1).
    """
    user = user_doc.get("user", "")
    creds = user_doc.get("credentials") or {}
    records: list[HashRecord] = []
    if "MONGODB-CR" in creds:
        records.append({"type": "mongodb-cr", "user": user, "hash": creds["MONGODB-CR"]})
    elif user_doc.get("pwd"):  # MongoDB < 2.6 system.users schema
        records.append({"type": "mongodb-cr", "user": user, "hash": user_doc["pwd"]})
    for mech in ("SCRAM-SHA-1", "SCRAM-SHA-256"):
        c = creds.get(mech)
        if not c:
            continue
        records.append({
            "type": mech.lower(), "user": user, "salt": c["salt"],
            "iterations": int(c["iterationCount"]),
            "stored_key": c["storedKey"], "server_key": c.get("serverKey"),
        })
    return records


def record_from_couch_user(doc: dict[str, Any]) -> HashRecord | None:
    """Hash record from a CouchDB ``_users`` document, or None if it holds no hash."""
    salt = doc.get("salt")
    if salt is None:
        return None
    if doc.get("password_scheme") == "pbkdf2" or "derived_key" in doc:
        return {"type": "couch-pbkdf2", "user": doc.get("name"), "salt": salt,
                "iterations": int(doc.get("iterations", 10)), "hash": doc["derived_key"],
                "prf": doc.get("pbkdf2_prf", "sha")}
    if "password_sha" in doc:
        return {"type": "couch-simple", "user": doc.get("name"), "salt": salt,
                "hash": doc["password_sha"]}
    return None


def run(hash_records: list[HashRecord], wordlist: str | None = None,
        charset: str | None = None, max_len: int | None = None,
        force: bool = False) -> dict[str, str]:
    """Crack several records; returns ``{user: password}`` for the ones that fell.

    Records of the same user are tried in order and the user is skipped once cracked.
    """
    results: dict[str, str] = {}
    for rec in hash_records:
        user = rec.get("user") or "?"
        if user in results:
            continue
        output.info(f"cracking {rec['type']} hash for '{user}'")
        pw = crack(rec, wordlist=wordlist, charset=charset, max_len=max_len, force=force)
        if pw is not None:
            output.success(f"cracked {user}:{pw}")
            results[user] = pw
        else:
            output.warn(f"no match for '{user}' ({rec['type']})")
    return results
