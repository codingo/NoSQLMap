import base64
import hashlib
import hmac
import os

import pytest

from nosqlmap.db import crack


def _scram_doc(mech: str, user: str, password: str, iterations: int) -> dict:
    salt = os.urandom(16)
    algo = "sha1" if mech == "SCRAM-SHA-1" else "sha256"
    secret = (hashlib.md5(f"{user}:mongo:{password}".encode()).hexdigest()
              if algo == "sha1" else password)
    salted = hashlib.pbkdf2_hmac(algo, secret.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", algo).digest()
    b64 = lambda b: base64.b64encode(b).decode()
    return {
        "iterationCount": iterations, "salt": b64(salt),
        "storedKey": b64(hashlib.new(algo, client_key).digest()),
        "serverKey": b64(hmac.new(salted, b"Server Key", algo).digest()),
    }


@pytest.fixture
def wordlist(tmp_path):
    p = tmp_path / "words.txt"
    p.write_bytes(b"admin\r\n\nletmein\nhunter2\n\xff\xfebroken\npassword\n")
    return str(p)


def test_mongodb_cr(wordlist):
    rec = {"type": "mongodb-cr", "user": "bob", "hash": crack.mongo_cr_hash("bob", "hunter2")}
    assert crack.crack(rec, wordlist=wordlist) == "hunter2"
    assert crack.crack({**rec, "hash": crack.mongo_cr_hash("bob", "nope")}, wordlist=wordlist) is None


@pytest.mark.parametrize("mech", ["SCRAM-SHA-1", "SCRAM-SHA-256"])
def test_scram(mech, wordlist):
    doc = {"user": "alice", "credentials": {mech: _scram_doc(mech, "alice", "letmein", 4096)}}
    (rec,) = crack.records_from_mongo_user(doc)
    assert rec["type"] == mech.lower()
    assert crack.crack(rec, wordlist=wordlist) == "letmein"
    assert not crack.verify(rec, "letmeim")


def test_scram_sha256_saslprep():
    # U+00AD (soft hyphen) is mapped to nothing by SASLprep, U+2168 NFKC-normalises to "IX"
    doc = {"user": "u", "credentials": {"SCRAM-SHA-256": _scram_doc("SCRAM-SHA-256", "u", "IX", 4096)}}
    (rec,) = crack.records_from_mongo_user(doc)
    assert crack.verify(rec, "I­X")
    assert crack.verify(rec, "Ⅸ")
    assert crack.saslprep("a b") == "a b"
    with pytest.raises(ValueError):
        crack.saslprep("a\u0007")


def test_mongo_user_record_order():
    doc = {"user": "x", "credentials": {
        "SCRAM-SHA-256": _scram_doc("SCRAM-SHA-256", "x", "pw", 4096),
        "SCRAM-SHA-1": _scram_doc("SCRAM-SHA-1", "x", "pw", 4096),
    }}
    assert [r["type"] for r in crack.records_from_mongo_user(doc)] == ["scram-sha-1", "scram-sha-256"]
    legacy = crack.records_from_mongo_user({"user": "x", "pwd": "abc"})
    assert legacy == [{"type": "mongodb-cr", "user": "x", "hash": "abc"}]


def test_couch_simple(wordlist):
    doc = {"name": "c", "salt": "s4lt", "password_sha": hashlib.sha1(b"password" + b"s4lt").hexdigest()}
    rec = crack.record_from_couch_user(doc)
    assert rec["type"] == "couch-simple"
    assert crack.crack(rec, wordlist=wordlist) == "password"


@pytest.mark.parametrize("prf,algo,dklen", [("sha", "sha1", 20), ("sha256", "sha256", 32)])
def test_couch_pbkdf2(prf, algo, dklen, wordlist):
    dk = hashlib.pbkdf2_hmac(algo, b"admin", b"abcdef0123", 1000, dklen).hex()
    doc = {"name": "c", "password_scheme": "pbkdf2", "salt": "abcdef0123",
           "iterations": 1000, "derived_key": dk}
    if prf == "sha256":
        doc["pbkdf2_prf"] = "sha256"
    rec = crack.record_from_couch_user(doc)
    assert rec["prf"] == prf
    assert crack.crack(rec, wordlist=wordlist) == "admin"


def test_couch_no_hash():
    assert crack.record_from_couch_user({"name": "x", "type": "user"}) is None


def test_brute_force():
    rec = {"type": "mongodb-cr", "user": "u", "hash": crack.mongo_cr_hash("u", "z9")}
    assert crack.crack(rec, charset="lower+digits", max_len=2) == "z9"
    assert crack.crack(rec, charset="lower", max_len=2) is None
    assert crack.crack(rec, charset="9z", max_len=2) == "z9"


def test_brute_force_bound():
    rec = {"type": "mongodb-cr", "user": "u", "hash": "00"}
    assert crack.brute_size("ab", 3) == 2 + 4 + 8
    assert crack.crack(rec, charset="all", max_len=8) is None  # refused, too big


def test_wordlist_then_brute(wordlist):
    rec = {"type": "couch-simple", "salt": "x", "hash": crack.couch_simple_hash("ab", "x")}
    assert crack.crack(rec, wordlist=wordlist, charset="ab", max_len=2) == "ab"


def test_run_multi(wordlist):
    recs = [
        {"type": "mongodb-cr", "user": "a", "hash": crack.mongo_cr_hash("a", "admin")},
        {"type": "mongodb-cr", "user": "a", "hash": "ignored-after-crack"},
        {"type": "mongodb-cr", "user": "b", "hash": crack.mongo_cr_hash("b", "zzzz-not-in-list")},
    ]
    assert crack.run(recs, wordlist=wordlist) == {"a": "admin"}


def test_unknown_type():
    with pytest.raises(ValueError):
        crack.make_verifier({"type": "bcrypt"})
