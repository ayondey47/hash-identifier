#!/usr/bin/env python3
"""Command-line interface for hashid.

    python cli.py 5f4dcc3b5aa765d61d8327deb882cf99
    python cli.py '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'
    python cli.py --file hashes.txt
"""
import argparse

from hashid import identify


def _report(value: str) -> None:
    cands = identify(value)
    if not cands:
        print(f"{value[:40]}\n  no known format matched")
        return
    print(value[:60])
    for c in cands:
        mode = f"hashcat -m {c.hashcat_mode}" if c.hashcat_mode is not None else "—"
        print(f"  {c.algorithm:<28} [{c.confidence:<6}] {mode}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Identify a hash's algorithm.")
    parser.add_argument("hash", nargs="?", help="hash string to identify")
    parser.add_argument("--file", help="identify each line of a file")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    _report(line)
                    print()
        return 0
    if args.hash:
        _report(args.hash)
        return 0
    parser.error("provide a hash or --file")


if __name__ == "__main__":
    raise SystemExit(main())
