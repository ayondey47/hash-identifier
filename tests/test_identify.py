import hashlib

import pytest

from hashid import identify


def _algos(value):
    return [c.algorithm for c in identify(value)]


def test_md5_real_hash():
    h = hashlib.md5(b"password").hexdigest()  # 5f4dcc3b5aa765d61d8327deb882cf99
    cands = identify(h)
    assert cands[0].algorithm == "MD5"
    assert cands[0].hashcat_mode == 0
    assert cands[0].confidence == "high"


def test_sha1_real_hash():
    h = hashlib.sha1(b"password").hexdigest()
    assert identify(h)[0].algorithm == "SHA-1"
    assert identify(h)[0].hashcat_mode == 100


def test_sha256_real_hash():
    h = hashlib.sha256(b"password").hexdigest()
    assert identify(h)[0].algorithm == "SHA-256"


def test_sha512_real_hash():
    h = hashlib.sha512(b"password").hexdigest()
    assert identify(h)[0].algorithm == "SHA-512"


def test_sha224_length():
    h = hashlib.sha224(b"x").hexdigest()
    assert identify(h)[0].algorithm == "SHA-224"


def test_sha384_length():
    h = hashlib.sha384(b"x").hexdigest()
    assert identify(h)[0].algorithm == "SHA-384"


def test_high_confidence_ranked_first():
    h = hashlib.md5(b"x").hexdigest()
    cands = identify(h)
    assert cands[0].confidence == "high"
    assert all(c.confidence != "high" for c in cands[1:])


def test_md5_offers_ntlm_alternative():
    h = hashlib.md5(b"x").hexdigest()
    assert "NTLM" in _algos(h)


def test_bcrypt():
    h = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    cands = identify(h)
    assert cands[0].algorithm == "bcrypt"
    assert cands[0].hashcat_mode == 3200


def test_sha512crypt():
    h = "$6$rounds=5000$abc$" + "x" * 86
    assert identify(h)[0].algorithm == "sha512crypt"


def test_md5crypt():
    h = "$1$abcdefgh$" + "a" * 22
    assert identify(h)[0].algorithm == "md5crypt"


def test_argon2():
    h = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaHZhbHVl"
    assert identify(h)[0].algorithm == "Argon2"


def test_salted_md5_pair():
    h = "5f4dcc3b5aa765d61d8327deb882cf99:1234"
    assert "salted" in identify(h)[0].algorithm


def test_unknown_returns_empty():
    assert identify("hello world") == []
    assert identify("xyz123") == []  # non-hex, no prefix


def test_empty_input():
    assert identify("") == []
    assert identify("   ") == []


def test_whitespace_stripped():
    h = "  " + hashlib.md5(b"x").hexdigest() + "  "
    assert identify(h)[0].algorithm == "MD5"


def test_uppercase_hex_accepted():
    h = hashlib.sha1(b"x").hexdigest().upper()
    assert identify(h)[0].algorithm == "SHA-1"
