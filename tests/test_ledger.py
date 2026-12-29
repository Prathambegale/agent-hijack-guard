import json
import sqlite3

import pytest

from hijackguard import Ledger
from hijackguard.ledger import inclusion_proof, merkle_root, verify_inclusion


def filled(path, n=9):
    book = Ledger(path)
    for i in range(n):
        book.append("decision", {"tool": f"t{i}"})
    return book


def test_clean_ledger_verifies(tmp_path):
    book = filled(tmp_path / "l.db")
    book.sign_root()
    assert book.verify().ok and book.verify().entries == 9


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE entries SET body=replace(body,'t3','tX') WHERE seq=3",
        "DELETE FROM entries WHERE seq=4",
        "DELETE FROM entries WHERE seq=8",  # cutting off the end is caught by the signed root
        "UPDATE roots SET root=hex(zeroblob(32))",
    ],
)
def test_tampering_is_found(tmp_path, sql):
    book = filled(tmp_path / "l.db")
    book.sign_root()
    raw = sqlite3.connect(tmp_path / "l.db")
    raw.execute(sql)
    raw.commit()
    assert not book.verify().ok


def test_rewriting_the_whole_chain_still_fails_against_the_signature(tmp_path):
    book = filled(tmp_path / "l.db")
    book.sign_root()
    raw = sqlite3.connect(tmp_path / "l.db")
    import hashlib

    prev = "0" * 64
    for seq, body in raw.execute("SELECT seq, body FROM entries ORDER BY seq").fetchall():
        body = body.replace('"t0"', '"forged"')
        digest = hashlib.sha256(prev.encode() + body.encode()).hexdigest()
        raw.execute("UPDATE entries SET body=?, prev=?, hash=? WHERE seq=?", (body, prev, digest, seq))
        prev = digest
    raw.commit()
    assert "signed" in book.verify().problem


def test_proof_needs_only_the_public_key(tmp_path):
    book = filled(tmp_path / "l.db")
    bundle = json.loads(json.dumps(book.prove(5)))
    assert Ledger.check_proof(bundle, book.public_key)
    assert not Ledger.check_proof({**bundle, "entry": bundle["entry"].replace("t5", "t6")}, book.public_key)
    assert not Ledger.check_proof({**bundle, "seq": 4}, book.public_key)
    assert not Ledger.check_proof(bundle, Ledger().public_key)


def test_every_leaf_of_every_small_tree():
    for n in range(1, 34):
        leaves = [bytes([i]) * 32 for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            proof = inclusion_proof(leaves, i)
            assert verify_inclusion(leaves[i], i, n, proof, root)
            assert not verify_inclusion(b"x" * 32, i, n, proof, root)


def test_files_are_private(tmp_path):
    filled(tmp_path / "l.db")
    assert (tmp_path / "l.db").stat().st_mode & 0o077 == 0
    assert (tmp_path / "l.key").stat().st_mode & 0o077 == 0
