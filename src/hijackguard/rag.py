"""A vector index that remembers who could have written each chunk.

RAG usually throws provenance away: after embedding, a wiki page and a customer's support ticket are both just
"context". Here the label is decided once, at ingestion, where the source is still known, and travels with the
chunk. Each payload is authenticated with a key the database does not have, so someone who can write to Qdrant
cannot promote their own document to trusted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .labels import Trust
from .normalize import loose

Embedder = Callable[[Sequence[str]], list[list[float]]]


def hashing_embedder(dim: int = 512) -> Embedder:
    """Word and character n-gram hashing. Needs no download, so the demo and tests run offline.

    It matches words, not meaning. Pass a real embedding model in production.
    """

    def one(text: str) -> list[float]:
        vec = [0.0] * dim
        for word in re.findall(r"\w+", loose(text)):
            for gram in {word, *(word[i : i + 4] for i in range(len(word) - 3))}:
                h = int.from_bytes(hashlib.blake2b(gram.encode(), digest_size=8).digest(), "big")
                vec[h % dim] += 1.0 if (h >> 32) & 1 else -1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    return lambda texts: [one(t) for t in texts]


@dataclass(frozen=True)
class Chunk:
    text: str
    source: str
    trust: Trust
    tags: frozenset[str]
    score: float
    authentic: bool


class LabelledIndex:
    def __init__(self, client: Any, key: bytes, collection: str = "hijackguard", embed: Embedder | None = None) -> None:
        if len(key) < 32:
            raise ValueError("the signing key must be at least 32 bytes")
        from qdrant_client import models

        self._m = models
        self.client = client
        self.collection = collection
        self._key = key
        self.embed = embed or hashing_embedder()
        if not client.collection_exists(collection):
            size = len(self.embed(["size"])[0])
            client.create_collection(
                collection, vectors_config=models.VectorParams(size=size, distance=models.Distance.COSINE)
            )

    def _mac(self, payload: dict[str, Any]) -> str:
        body = json.dumps(
            [payload.get(k) for k in ("text", "source", "trust", "tags")], sort_keys=True, ensure_ascii=False
        )
        return hmac.new(self._key, f"{self.collection}\n{body}".encode(), hashlib.sha256).hexdigest()

    def add(
        self, text: str, *, source: str, trust: Trust | str, tags: Sequence[str] = (), chunk_words: int = 120
    ) -> int:
        words = text.split()
        step = max(1, chunk_words - 20)
        pieces = [" ".join(words[i : i + chunk_words]) for i in range(0, max(1, len(words) - 20), step)]
        points = []
        for i, (piece, vec) in enumerate(zip(pieces, self.embed(pieces), strict=True)):
            payload: dict[str, Any] = {
                "text": piece,
                "source": source,
                "trust": Trust.parse(trust).name.lower(),
                "tags": sorted(tags),
            }
            payload["mac"] = self._mac(payload)
            pid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.collection}/{source}/{i}"))
            points.append(self._m.PointStruct(id=pid, vector=vec, payload=payload))
        self.client.upsert(self.collection, points=points)
        return len(points)

    def search(self, query: str, k: int = 4) -> list[Chunk]:
        hits = self.client.query_points(self.collection, query=self.embed([query])[0], limit=k, with_payload=True)
        out = []
        for p in hits.points:
            body = p.payload or {}
            ok = hmac.compare_digest(str(body.get("mac", "")), self._mac(body))
            trust = Trust.parse(body["trust"]) if ok else Trust.UNTRUSTED
            out.append(
                Chunk(str(body.get("text", "")), str(body.get("source", "?")), trust,
                      frozenset(body.get("tags") or ()), float(p.score), ok)
            )  # fmt: skip
        return out

    def as_tool(
        self, name: str = "search_docs", description: str = "Search the company's documents.", k: int = 4
    ) -> Any:
        """A LangChain tool whose labels reach :class:`hijackguard.langgraph.HijackGuardMiddleware` out of band."""
        from langchain_core.tools import tool

        @tool(name, description=description, response_format="content_and_artifact")
        def search(query: str) -> tuple[str, dict[str, Any]]:
            chunks = self.search(query, k)
            content = json.dumps([{"source": c.source, "text": c.text} for c in chunks], ensure_ascii=False)
            labels = {f"[{i}]": {"trust": c.trust.name.lower(), "tags": sorted(c.tags)} for i, c in enumerate(chunks)}
            return content, {"hijackguard_labels": labels}

        return search
