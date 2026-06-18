"""Heuristic hash identification.

Modular-crypt formats (``$id$...``) are matched by prefix; otherwise the string
is classified by hex length. Results are ordered by confidence, with the
``hashcat`` mode number included where it's well known.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# hex length -> list of (algorithm, hashcat mode, confidence)
_HEX_BY_LENGTH = {
    32: [("MD5", 0, "high"), ("MD4", 900, "low"), ("NTLM", 1000, "medium"),
         ("LM", 3000, "low")],
    40: [("SHA-1", 100, "high"), ("RIPEMD-160", 6000, "low")],
    56: [("SHA-224", 1300, "high"), ("SHA3-224", 17300, "low")],
    64: [("SHA-256", 1400, "high"), ("SHA3-256", 17400, "low"),
         ("BLAKE2s", None, "low"), ("Keccak-256", 17800, "low")],
    96: [("SHA-384", 10800, "high"), ("SHA3-384", 17500, "low")],
    128: [("SHA-512", 1700, "high"), ("SHA3-512", 17600, "low"),
          ("BLAKE2b", 600, "low"), ("Whirlpool", 6100, "low")],
}

# Modular-crypt / prefixed formats: (regex, algorithm, hashcat mode)
_PREFIXED = [
    (re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"), "bcrypt", 3200),
    (re.compile(r"^\$1\$[./A-Za-z0-9]{0,8}\$[./A-Za-z0-9]{22}$"), "md5crypt", 500),
    (re.compile(r"^\$5\$"), "sha256crypt", 7400),
    (re.compile(r"^\$6\$"), "sha512crypt", 1800),
    (re.compile(r"^\$argon2(id|i|d)\$"), "Argon2", None),
    (re.compile(r"^\$pbkdf2-sha256\$"), "PBKDF2-HMAC-SHA256", 10900),
    (re.compile(r"^\{SSHA\}"), "SSHA (LDAP)", 111),
    (re.compile(r"^\{SHA\}"), "SHA-1 (LDAP)", 101),
    (re.compile(r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{1,}$"), "MD5 (salted, hash:salt)", 10),
]


@dataclass(frozen=True)
class Candidate:
    algorithm: str
    hashcat_mode: object  # int or None
    confidence: str       # high / medium / low


def identify(value: str) -> List[Candidate]:
    """Return ranked candidate algorithms for a hash *value*.

    An empty list means the input matched no known format.
    """
    value = value.strip()
    if not value:
        return []

    for pattern, algo, mode in _PREFIXED:
        if pattern.match(value):
            return [Candidate(algo, mode, "high")]

    if _HEX_RE.match(value):
        entries = _HEX_BY_LENGTH.get(len(value))
        if entries:
            order = {"high": 0, "medium": 1, "low": 2}
            ranked = sorted(entries, key=lambda e: order[e[2]])
            return [Candidate(a, m, c) for a, m, c in ranked]

    return []
