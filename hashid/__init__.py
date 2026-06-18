"""hashid — dependency-free hash-type identifier.

Guesses the algorithm(s) behind a hash string from its length, character set,
and any modular-crypt prefix ($2b$, $6$, …). For CTFs, log triage, and deciding
which cracking mode to use.
"""
from .identify import identify, Candidate

__all__ = ["identify", "Candidate"]
