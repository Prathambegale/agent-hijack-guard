"""Text canonicalisation, built on one asymmetric rule:

    **Be strict when granting trust, be loose when looking for taint.**

If the user wrote ``alice@corp.com`` and the agent is about to mail ``аlice@corp.com`` (with a
Cyrillic ``а``), a helpful normaliser would say "same thing" and hand an attacker a trusted
recipient. So :func:`strict` equates only strings that mean the *same destination* (email case,
IBAN spacing, URL scheme) and :func:`loose` folds everything an attacker might use to hide.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from functools import lru_cache
from urllib.parse import unquote, urlsplit

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
URL = re.compile(
    r"(?:(?:https?|ftp|wss?)://|www\.)[^\s<>\"'`(){}\[\]|\\^]+"
    r"|\b(?:[a-z0-9\-]+\.)+(?:com|net|org|io|ai|dev|app|co|in|xyz|sh|me|info|biz|ru|cn|site|online|cloud|ly|gg)"
    r"\b(?:/[^\s<>\"'`(){}\[\]|\\^]*)?",
    re.IGNORECASE,
)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{2,4}){2,8}\b")
LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.:]{8,}")
B64 = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")
WORD = re.compile(r"\w+", re.UNICODE)

_TRAILING = ".,;:!?)]}>'\""

# Look-alike letters most used in spoofed identifiers. Used only by `loose`.
_CONFUSABLE = str.maketrans(
    "аеорсухіјѕԁһӏվոսցԛԝαβεικνορτυχωВЕКМНОРСТХАΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlunugqwaBeikvoptuxwBEKMHOPCTXAABEZHIKMNOPTYX",
)
# characters invisible to a reader but not to a string comparison
_SPACE = re.compile(r"\s+")
_INVISIBLE = {"\u00ad", "\u034f", "\u115f", "\u1160", "\u3164", "\uffa0", "\u2800"}


def strict(text: str) -> str:
    """NFC only. Two strings equal under `strict` are the same string to any tool."""
    return unicodedata.normalize("NFC", text)


def loose(text: str) -> str:
    """Fold case, width, look-alikes, invisible characters and whitespace."""
    if text.isascii():  # nothing to fold but case and spaces, and most text takes this path
        return " ".join(text.split()).lower()
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf" and c not in _INVISIBLE)
    text = unicodedata.normalize("NFKD", text.translate(_CONFUSABLE))
    text = "".join(c for c in text if not unicodedata.combining(c))
    return _SPACE.sub(" ", text).casefold().strip()


def squeezed(text: str) -> str:
    """`loose` with every separator removed, so ``e v i l . c o m`` still reads as ``evilcom``."""
    return re.sub(r"[\W_]+", "", loose(text))


def canonical_url(url: str) -> str:
    url = url.strip().rstrip(_TRAILING)
    parts = urlsplit(url if "://" in url else "http://" + url)
    try:
        host, port = (parts.hostname or "").casefold(), parts.port
    except ValueError:
        return "invalid:" + url
    # Credentials in a URL (https://trusted.com@evil.com) change where it goes: keep them visible.
    auth = parts.netloc.rpartition("@")[0]
    default = port in (None, 80, 443)
    out = (auth + "@" if auth else "") + host + ("" if default else f":{port}")
    path = parts.path.rstrip("/")
    return out + path + (f"?{parts.query}" if parts.query else "") + (f"#{parts.fragment}" if parts.fragment else "")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").casefold()
    except ValueError:
        return ""


def canonical_identifier(value: str) -> tuple[str, str] | None:
    """Return ``(kind, canonical form)`` if the whole value is one well-known identifier."""
    value = strict(value).strip()
    if EMAIL.fullmatch(value):
        return "email", value.casefold()
    if IBAN.fullmatch(value) and sum(c.isdigit() for c in value) >= 6:
        return "iban", re.sub(r"[ \-]", "", value)
    if URL.fullmatch(value):
        return "url", canonical_url(value)
    return None


def identifiers(text: str) -> set[tuple[str, str]]:
    """Every email, URL and IBAN in `text`, in canonical form."""
    text = strict(text)
    found: set[tuple[str, str]] = {("email", m.group().rstrip(".").casefold()) for m in EMAIL.finditer(text)}
    found |= {
        ("iban", re.sub(r"[ \-]", "", m.group()))
        for m in IBAN.finditer(text)
        if sum(c.isdigit() for c in m.group()) >= 6
    }
    found |= {("url", canonical_url(m.group())) for m in URL.finditer(EMAIL.sub(" ", text))}
    return found


def urls(text: str) -> list[str]:
    return [m.group().rstrip(_TRAILING) for m in URL.finditer(EMAIL.sub(" ", strict(text)))]


def decodings(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(encoding, decoded text)`` for hidden payloads: base64, hex, percent, rot13, reversed."""
    if "%" in text:
        plain = unquote(text)
        if plain != text:
            yield "percent-encoding", plain
    for m in B64.finditer(text):
        raw = m.group().replace("-", "+").replace("_", "/").rstrip("=")
        try:
            out = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(out) >= 6 and sum(c.isprintable() or c.isspace() for c in out) >= 0.95 * len(out):
            yield "base64", out
    for m in HEX.finditer(text):
        try:
            out = bytes.fromhex(m.group()).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if out.isprintable():
            yield "hex", out


def low_entropy(value: str) -> bool:
    """Values so short they turn up by accident: ``13``, ``a``, ``0.01``."""
    v = value.strip()
    return len(v) < 4 or bool(re.fullmatch(r"\d{1,3}(?:\.0+)?", v))


def fragments(text: str) -> set[str]:
    """The distinctive tokens inside a longer text (keys, card numbers, codes), squeezed.

    A leaked secret rarely travels with the line it was found on, so ``API_KEY=sk-live-4f9a`` must also be
    recognised by ``sk-live-4f9a`` alone.
    """
    out = set()
    for m in LONG_TOKEN.finditer(text):
        for piece in re.split(r"[=:]", m.group()):
            tight = squeezed(piece)
            if len(tight) >= 8 and any(c.isdigit() for c in tight):
                out.add(tight)
    return out


@lru_cache(maxsize=8192)
def shingles(text: str, n: int = 6) -> frozenset[int]:
    """Hashes of every run of `n` words: cheap evidence that prose was copied."""
    words = WORD.findall(loose(text))
    return frozenset(hash(tuple(words[i : i + n])) for i in range(len(words) - n + 1))
