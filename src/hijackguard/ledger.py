"""A tamper-evident record of every decision.

Each entry commits to the one before it (hash chain), and entries are leaves of an RFC 6962 Merkle
tree whose root is signed with Ed25519. An auditor holding only the public key and a signed root can
check that one decision is in the log, and that nothing before the root was edited or removed,
without being shown the other entries.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = leaves
    # Equivalent to the RFC 6962 recursion: an odd node is promoted, never duplicated.
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


def inclusion_proof(leaves: list[bytes], index: int) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return [*inclusion_proof(leaves[:k], index), merkle_root(leaves[k:])]
    return [*inclusion_proof(leaves[k:], index - k), merkle_root(leaves[:k])]


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes], root: bytes) -> bool:
    def climb(index: int, size: int, proof: list[bytes]) -> bytes:
        if size == 1:
            if proof:
                raise ValueError
            return leaf
        k = _split(size)
        if index < k:
            return _node(climb(index, k, proof[:-1]), proof[-1])
        return _node(proof[-1], climb(index - k, size - k, proof[:-1]))

    if not 0 <= index < size:
        return False
    try:
        return climb(index, size, proof) == root
    except (IndexError, ValueError):
        return False


@dataclass(frozen=True)
class Check:
    ok: bool
    entries: int
    problem: str = ""


class Ledger:
    """SQLite-backed. One writer lock, WAL mode, safe for several short-lived processes."""

    def __init__(self, path: str | Path = ":memory:", key_path: str | Path | None = None) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        if self.path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS entries(
              seq INTEGER PRIMARY KEY, body TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS roots(
              size INTEGER PRIMARY KEY, root TEXT NOT NULL, ts REAL NOT NULL, signature TEXT NOT NULL);
            """
        )
        if self.path != ":memory:":
            os.chmod(self.path, 0o600)
        self._key = self._load_key(key_path)

    def _load_key(self, key_path: str | Path | None) -> Ed25519PrivateKey:
        if key_path is None:
            if self.path == ":memory:":
                return Ed25519PrivateKey.generate()
            key_path = Path(self.path).with_suffix(".key")
        key_path = Path(key_path)
        if key_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{key_path} is not an Ed25519 key")
            return key
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        return key

    @property
    def public_key(self) -> str:
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return raw.hex()

    def append(self, kind: str, body: dict[str, Any]) -> int:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev = (row[0] + 1, row[1]) if row else (0, GENESIS)
                text = canonical({"seq": seq, "ts": round(time.time(), 3), "kind": kind, **body}).decode()
                digest = hashlib.sha256(prev.encode() + text.encode()).hexdigest()
                self._db.execute("INSERT INTO entries VALUES (?,?,?,?)", (seq, text, prev, digest))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return seq

    def entries(self, limit: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT body, hash FROM entries ORDER BY seq"
        if limit:
            sql = (
                f"SELECT * FROM (SELECT body, hash, seq FROM entries ORDER BY seq DESC LIMIT {int(limit)}) ORDER BY seq"  # noqa: S608
            )
        with self._lock:
            return [{**json.loads(r[0]), "hash": r[1]} for r in self._db.execute(sql)]

    def _leaves(self, size: int | None = None) -> list[bytes]:
        rows = self._db.execute(
            "SELECT body FROM entries WHERE seq < ? ORDER BY seq", (size if size is not None else 2**62,)
        )
        return [_leaf(r[0].encode()) for r in rows]

    def sign_root(self) -> dict[str, Any]:
        with self._lock:
            leaves = self._leaves()
            head = {"size": len(leaves), "root": merkle_root(leaves).hex(), "ts": round(time.time(), 3)}
            signature = self._key.sign(canonical(head)).hex()
            self._db.execute(
                "INSERT OR REPLACE INTO roots VALUES (?,?,?,?)",
                (head["size"], head["root"], head["ts"], signature),
            )
        return {**head, "signature": signature, "public_key": self.public_key}

    def prove(self, seq: int) -> dict[str, Any]:
        head = self.sign_root()
        with self._lock:
            leaves = self._leaves(head["size"])
            row = self._db.execute("SELECT body FROM entries WHERE seq=?", (seq,)).fetchone()
        if row is None:
            raise KeyError(f"no entry {seq}")
        return {
            "entry": row[0],
            "seq": seq,
            "proof": [p.hex() for p in inclusion_proof(leaves, seq)],
            "head": head,
        }

    @staticmethod
    def check_proof(bundle: dict[str, Any], public_key: str) -> bool:
        head = bundle["head"]
        signed = {k: head[k] for k in ("size", "root", "ts")}
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
                bytes.fromhex(head["signature"]), canonical(signed)
            )
        except (InvalidSignature, ValueError):
            return False
        return verify_inclusion(
            _leaf(bundle["entry"].encode()),
            bundle["seq"],
            head["size"],
            [bytes.fromhex(p) for p in bundle["proof"]],
            bytes.fromhex(head["root"]),
        )

    def verify(self) -> Check:
        """Recompute the whole chain and every signed root."""
        with self._lock:
            prev, n = GENESIS, 0
            for seq, body, p, h in self._db.execute("SELECT seq, body, prev, hash FROM entries ORDER BY seq"):
                if seq != n:
                    return Check(False, n, f"entry {n} is missing")
                if p != prev or hashlib.sha256(prev.encode() + body.encode()).hexdigest() != h:
                    return Check(False, n, f"entry {seq} was changed after it was written")
                prev, n = h, n + 1
            pub = self._key.public_key()
            leaves = self._leaves()
            for size, root, ts, sig in self._db.execute("SELECT size, root, ts, signature FROM roots"):
                try:
                    pub.verify(bytes.fromhex(sig), canonical({"size": size, "root": root, "ts": ts}))
                except InvalidSignature:
                    return Check(False, n, f"the signature over the first {size} entries is not valid")
                if size > n or merkle_root(leaves[:size]).hex() != root:
                    return Check(False, n, f"the first {size} entries no longer match the root signed for them")
        return Check(True, n)

    def close(self) -> None:
        self._db.close()
