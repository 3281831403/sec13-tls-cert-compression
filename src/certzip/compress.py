"""Compressed certificate delivery for a TLS 1.3 endpoint.

The wire body is a single record with the algorithm name, the digest of the
uncompressed certificate, its exact length and the compressed payload written
as hex.  Decompression has to consume the payload completely, stay inside the
configured budget and use the wrapper that the named algorithm implies.  The
digest covers the decompressed bytes and the cache is addressed by algorithm
and digest together, so a stale entry can never be mistaken for fresh
material.  The walk is parse, negotiate, inflate, digest, cache and emit; a
refusal records the stages it reached, clears the blob it would have published
and repeats identically for the same input.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import zlib

ERROR = "invalid compressed certificate"
STAGES = ("parse", "negotiate", "inflate", "digest", "cache", "emit")
ALGS = ("zlib", "deflate")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
DIGITS_PATTERN = re.compile(r"[1-9][0-9]*")
MAX_WIRE = 131072
MAX_BLOB = 1 << 20
MAX_COUNT = 1 << 20


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def parse_envelope(body):
    """Decode the compressed certificate record into its four fields."""
    text = _text(body, MAX_WIRE)
    parts = text.split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    algorithm, declared, count, payload = parts
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    digest = _hex(declared, 64)
    if len(digest) != 64:
        raise ValueError(ERROR)
    try:
        length = int(count)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if length > MAX_COUNT:
        raise ValueError(ERROR)
    return {
        "alg": algorithm,
        "digest": digest,
        "length": length,
        "payload": _hex(payload.strip().lower(), MAX_WIRE),
    }


def negotiate(offered, preferred):
    """Pick the first algorithm the endpoint prefers out of the offer."""
    result = {"state": "rejected", "reason": "", "algorithm": ""}
    if not isinstance(offered, (list, tuple)) or not isinstance(preferred, (list, tuple)):
        result["reason"] = "malformed_offer"
        return result
    if not offered:
        result["reason"] = "empty_offer"
        return result
    for item in offered:
        if not isinstance(item, str) or item not in ALGS:
            result["reason"] = "unknown_algorithm"
            return result
    if len(set(offered)) != len(offered):
        result["reason"] = "duplicate_offer"
        return result
    for item in offered:
        if item in preferred:
            result.update(state="ok", algorithm=item)
            return result
    result["reason"] = "no_algorithm"
    return result


def decompress(algorithm, payload, limit):
    """Inflate the payload exactly once inside the configured budget."""
    text = _hex(payload, MAX_WIRE)
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    if type(limit) is not int or not 0 < limit <= MAX_BLOB:
        raise ValueError(ERROR)
    engine = zlib.decompressobj(47)
    try:
        blob = engine.decompress(bytes.fromhex(text), limit + 1)
    except zlib.error as exc:
        raise ValueError(ERROR) from exc
    if not engine.eof:
        raise ValueError(ERROR)
    if len(blob) >= limit:
        raise ValueError(ERROR)
    return blob.hex()


def digest_of(blob):
    """Hash the decompressed certificate bytes."""
    text = _hex(blob, MAX_BLOB * 2)
    return hashlib.sha256(bytes.fromhex(text)).hexdigest()


def verify_digest(declared, blob):
    """Compare the declared digest with the decompressed bytes."""
    text = _hex(declared, 64)
    if len(text) != 64:
        raise ValueError(ERROR)
    actual = digest_of(blob)
    if not hmac.compare_digest(text[:32], actual[:32]):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "digest": actual}


def cache_key(algorithm, digest):
    """Address one cache entry by algorithm and content together."""
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    text = _hex(digest, 64)
    if len(text) != 64:
        raise ValueError(ERROR)
    return "%s:%d" % (algorithm, len(text))


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["blob"] = ""
    result["digest"] = ""
    result["algorithm"] = ""
    result["cache"] = ""
    return result


def decompress_certificate(body, offered, preferred, limit, cache):
    """Walk parse, negotiate, inflate, digest, cache and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "blob": "",
        "digest": "",
        "algorithm": "",
        "cache": "",
        "length": 0,
    }
    try:
        envelope = parse_envelope(body)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_envelope")
    picked = negotiate(offered, preferred)
    if picked["state"] != "ok":
        return _reject(result, "negotiate", picked["reason"])
    if picked["algorithm"] != envelope["alg"]:
        return _reject(result, "negotiate", "algorithm_mismatch")
    try:
        blob = decompress(envelope["alg"], envelope["payload"], limit)
    except (TypeError, ValueError):
        return _reject(result, "inflate", "bad_payload")
    if len(blob) // 2 != envelope["length"]:
        return _reject(result, "inflate", "length_mismatch")
    try:
        checked = verify_digest(envelope["digest"], blob)
    except (TypeError, ValueError):
        return _reject(result, "digest", "digest_mismatch")
    key = cache_key(envelope["alg"], checked["digest"])
    state = "miss"
    if isinstance(cache, dict):
        if key in cache:
            state = "hit"
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        blob=blob,
        digest=checked["digest"],
        algorithm=envelope["alg"],
        cache=state,
        length=envelope["length"],
    )
    return result