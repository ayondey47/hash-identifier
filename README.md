# Hash Identifier

[![tests](https://github.com/ayondey47/hash-identifier/actions/workflows/tests.yml/badge.svg)](https://github.com/ayondey47/hash-identifier/actions/workflows/tests.yml)

A dependency-free tool that guesses the **algorithm behind a hash** from its
length, character set, and any modular-crypt prefix (`$2b$`, `$6$`, `$argon2id$`
…). It ranks candidates by confidence and prints the matching **hashcat mode**,
so you know which cracking mode to reach for. Handy for CTFs and log triage.

## Install

Python 3.10+ standard library only.

```bash
git clone https://github.com/ayondey47/hash-identifier.git
cd hash-identifier
```

## Usage

```bash
python cli.py 5f4dcc3b5aa765d61d8327deb882cf99
#   MD5      [high  ] hashcat -m 0
#   NTLM     [medium] hashcat -m 1000
#   MD4      [low   ] hashcat -m 900
#   LM       [low   ] hashcat -m 3000

python cli.py '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'
#   bcrypt   [high  ] hashcat -m 3200

python cli.py --file hashes.txt
```

## Library use

```python
from hashid import identify

for c in identify("d41d8cd98f00b204e9800998ecf8427e"):
    print(c.algorithm, c.hashcat_mode, c.confidence)
# MD5 0 high
# NTLM 1000 medium
# ...
```

Each `Candidate` has `algorithm`, `hashcat_mode` (or `None`), and `confidence`
(`high`/`medium`/`low`). An empty list means no known format matched.

Recognised: raw hex digests (MD5/MD4/NTLM/LM, SHA-1, SHA-224/256/384/512, SHA-3
and BLAKE2 by length), bcrypt, md5crypt, sha256crypt, sha512crypt, Argon2,
PBKDF2-SHA256, LDAP `{SSHA}`/`{SHA}`, and salted `hash:salt` MD5.

> Length-based identification is inherently ambiguous (many algorithms share a
> digest size) — that's why same-length alternatives are listed, ranked by
> confidence.

## Tests

```bash
python -m pytest
```

17 tests verify identification of real digests produced by `hashlib` (MD5/SHA
family), bcrypt/md5crypt/sha512crypt/Argon2 prefixes, the confidence ordering,
the salted `hash:salt` form, uppercase-hex handling, and empty/unknown inputs.

## License

MIT — see [LICENSE](LICENSE).
